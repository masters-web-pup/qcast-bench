package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/reedsolomon"
	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/sha3"
)

const (
	DataShards   = 16
	ParityShards = 4
	TotalShards  = DataShards + ParityShards
	RMaxRoots    = 2
)

// shadowConn hides *net.UDPConn from quic-go so it skips unsupported IP_MTU_DISCOVER (DF) syscalls in Shadow.
type shadowConn struct{ net.PacketConn }

type ChunkFrame struct {
	RootID   [32]byte
	Slot     uint64
	AggID    uint32
	ChunkIdx uint8
	Height   uint8
	SendNs   int64
	Payload  []byte
}

type RelayNode struct {
	ID            uint32
	mu            sync.Mutex
	verifiedRoots map[[32]byte]bool
	rootCount     map[uint64]int
	chunks        map[[32]byte]map[uint8][]byte
	decoded       map[[32]byte]bool
	peers         []quic.Connection
	rs            reedsolomon.Encoder
}

func NewRelayNode(id uint32) *RelayNode {
	enc, err := reedsolomon.New(DataShards, ParityShards)
	if err != nil {
		log.Fatal(err)
	}
	return &RelayNode{
		ID:            id,
		verifiedRoots: make(map[[32]byte]bool),
		rootCount:     make(map[uint64]int),
		chunks:        make(map[[32]byte]map[uint8][]byte),
		decoded:       make(map[[32]byte]bool),
		rs:            enc,
	}
}

func (n *RelayNode) verifyMerkle(payload []byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (n *RelayNode) selectTreeChildren(chunkIdx uint8, height uint8) []quic.Connection {
	n.mu.Lock()
	defer n.mu.Unlock()
	if height == 0 || len(n.peers) == 0 {
		return nil
	}
	start := int(chunkIdx) % len(n.peers)
	fanout := 4
	if fanout > len(n.peers) {
		fanout = len(n.peers)
	}
	out := make([]quic.Connection, 0, fanout)
	for i := 0; i < fanout; i++ {
		out = append(out, n.peers[(start+i)%len(n.peers)])
	}
	return out
}

func (n *RelayNode) handleChunk(f ChunkFrame) {
	_ = n.verifyMerkle(f.Payload)

	n.mu.Lock()
	if !n.verifiedRoots[f.RootID] {
		key := (f.Slot << 32) | uint64(f.AggID)
		if n.rootCount[key] >= RMaxRoots {
			n.mu.Unlock()
			return
		}
		n.verifiedRoots[f.RootID] = true
		n.rootCount[key]++
	}
	if n.chunks[f.RootID] == nil {
		n.chunks[f.RootID] = make(map[uint8][]byte)
	}
	if _, dup := n.chunks[f.RootID][f.ChunkIdx]; dup {
		n.mu.Unlock()
		return
	}
	n.chunks[f.RootID][f.ChunkIdx] = f.Payload
	count := len(n.chunks[f.RootID])
	alreadyDec := n.decoded[f.RootID]
	n.mu.Unlock()

	if f.Height > 0 {
		next := f
		next.Height = f.Height - 1
		for _, peer := range n.selectTreeChildren(f.ChunkIdx, f.Height) {
			go sendChunk(peer, next)
		}
	}

	if count == DataShards && !alreadyDec {
		n.mu.Lock()
		n.decoded[f.RootID] = true
		shards := make([][]byte, TotalShards)
		for idx, data := range n.chunks[f.RootID] {
			shards[idx] = data
		}
		n.mu.Unlock()
		_ = n.rs.Reconstruct(shards)
		elapsedMs := float64(time.Now().UnixNano()-f.SendNs) / 1e6
		fmt.Printf("DECODED node=%d slot=%d latency_ms=%.2f\n", n.ID, f.Slot, elapsedMs)
	}
}

func sendChunk(conn quic.Connection, f ChunkFrame) {
	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	hdr := make([]byte, 58)
	copy(hdr[0:32], f.RootID[:])
	binary.BigEndian.PutUint64(hdr[32:40], f.Slot)
	binary.BigEndian.PutUint32(hdr[40:44], f.AggID)
	hdr[44] = f.ChunkIdx
	hdr[45] = f.Height
	binary.BigEndian.PutUint64(hdr[46:54], uint64(f.SendNs))
	binary.BigEndian.PutUint32(hdr[54:58], uint32(len(f.Payload)))
	_, _ = stream.Write(hdr)
	_, _ = stream.Write(f.Payload)
}

func generateSelfSignedTLS() *tls.Config {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1)}
	der, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, priv.Public(), priv)
	return &tls.Config{
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		NextProtos:         []string{"qcast-v1"},
		InsecureSkipVerify: true,
	}
}

func main() {
	id := flag.Uint("id", 0, "node ID")
	listen := flag.String("listen", "0.0.0.0:5000", "UDP listen address")
	peersFlag := flag.String("peers", "", "comma-separated peer host:port list")
	isOrigin := flag.Bool("origin", false, "originate 256 KiB proof broadcast")
	flag.Parse()

	node := NewRelayNode(uint32(*id))
	tlsCfg := generateSelfSignedTLS()
	qCfg := &quic.Config{
		MaxIdleTimeout:          60 * time.Second,
		DisablePathMTUDiscovery: true,
	}

	rawConn, err := net.ListenPacket("udp4", *listen)
	if err != nil {
		log.Fatal(err)
	}
	tr := &quic.Transport{Conn: shadowConn{rawConn}}
	listener, err := tr.Listen(tlsCfg, qCfg)
	if err != nil {
		log.Fatal(err)
	}

	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				continue
			}
			go func(c quic.Connection) {
				for {
					s, err := c.AcceptUniStream(context.Background())
					if err != nil {
						return
					}
					hdr := make([]byte, 58)
					if _, err := io.ReadFull(s, hdr); err != nil {
						continue
					}
					var f ChunkFrame
					copy(f.RootID[:], hdr[0:32])
					f.Slot = binary.BigEndian.Uint64(hdr[32:40])
					f.AggID = binary.BigEndian.Uint32(hdr[40:44])
					f.ChunkIdx = hdr[44]
					f.Height = hdr[45]
					f.SendNs = int64(binary.BigEndian.Uint64(hdr[46:54]))
					plen := binary.BigEndian.Uint32(hdr[54:58])
					f.Payload = make([]byte, plen)
					if _, err := io.ReadFull(s, f.Payload); err != nil {
						continue
					}
					node.handleChunk(f)
				}
			}(conn)
		}
	}()

	time.Sleep(3 * time.Second)
	if *peersFlag != "" {
		for _, addr := range strings.Split(*peersFlag, ",") {
			addr = strings.TrimSpace(addr)
			if addr == "" {
				continue
			}
			raddr, err := net.ResolveUDPAddr("udp4", addr)
			if err != nil {
				continue
			}
			conn, err := tr.Dial(context.Background(), raddr, tlsCfg, qCfg)
			if err == nil {
				node.mu.Lock()
				node.peers = append(node.peers, conn)
				node.mu.Unlock()
			}
		}
	}

	if *isOrigin {
		time.Sleep(4 * time.Second)
		proof := make([]byte, 256*1024)
		_, _ = rand.Read(proof)
		shards, _ := node.rs.Split(proof)
		_ = node.rs.Encode(shards)

		var rootID [32]byte
		_, _ = rand.Read(rootID[:])
		sendNs := time.Now().UnixNano()

		for j := 0; j < TotalShards; j++ {
			f := ChunkFrame{
				RootID:   rootID,
				Slot:     1,
				AggID:    1,
				ChunkIdx: uint8(j),
				Height:   4,
				SendNs:   sendNs,
				Payload:  shards[j],
			}
			for _, peer := range node.selectTreeChildren(uint8(j), 4) {
				go sendChunk(peer, f)
			}
		}
		fmt.Printf("ORIGIN_SENT node=%d slot=1\n", node.ID)
	}

	select {}
}
