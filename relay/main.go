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
	MsgChunk     = 1
	MsgPullReq   = 2
)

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
	sendNs        map[[32]byte]int64
	slotOf        map[[32]byte]uint64
	aggOf         map[[32]byte]uint32
	decoded       map[[32]byte]bool
	repairArmed   map[[32]byte]bool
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
		sendNs:        make(map[[32]byte]int64),
		slotOf:        make(map[[32]byte]uint64),
		aggOf:         make(map[[32]byte]uint32),
		decoded:       make(map[[32]byte]bool),
		repairArmed:   make(map[[32]byte]bool),
		rs:            enc,
	}
}

func (n *RelayNode) addPeer(conn quic.Connection) {
	n.mu.Lock()
	n.peers = append(n.peers, conn)
	n.mu.Unlock()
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

func (n *RelayNode) armRepairTimer(rootID [32]byte) {
	go func() {
		for attempt := 0; attempt < 6; attempt++ {
			time.Sleep(150 * time.Millisecond)
			n.mu.Lock()
			if n.decoded[rootID] {
				n.mu.Unlock()
				return
			}
			var haveMask uint32
			for idx := range n.chunks[rootID] {
				haveMask |= (1 << idx)
			}
			peersCopy := append([]quic.Connection(nil), n.peers...)
			n.mu.Unlock()

			for _, p := range peersCopy {
				go sendPullReq(p, rootID, haveMask)
			}
		}
	}()
}

func (n *RelayNode) handlePullReq(conn quic.Connection, rootID [32]byte, haveMask uint32) {
	n.mu.Lock()
	cmap := n.chunks[rootID]
	if cmap == nil {
		n.mu.Unlock()
		return
	}
	var toSend []ChunkFrame
	for idx, data := range cmap {
		if (haveMask & (1 << idx)) == 0 {
			toSend = append(toSend, ChunkFrame{
				RootID:   rootID,
				Slot:     n.slotOf[rootID],
				AggID:    n.aggOf[rootID],
				ChunkIdx: idx,
				Height:   0,
				SendNs:   n.sendNs[rootID],
				Payload:  data,
			})
			if len(toSend) >= DataShards {
				break
			}
		}
	}
	n.mu.Unlock()

	for _, f := range toSend {
		go sendChunk(conn, f)
	}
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
		n.sendNs[f.RootID] = f.SendNs
		n.slotOf[f.RootID] = f.Slot
		n.aggOf[f.RootID] = f.AggID
	}
	if !n.repairArmed[f.RootID] {
		n.repairArmed[f.RootID] = true
		n.armRepairTimer(f.RootID)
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

func (n *RelayNode) serveConn(c quic.Connection) {
	for {
		s, err := c.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		tbuf := make([]byte, 1)
		if _, err := io.ReadFull(s, tbuf); err != nil {
			continue
		}
		if tbuf[0] == MsgChunk {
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
			n.handleChunk(f)
		} else if tbuf[0] == MsgPullReq {
			req := make([]byte, 36)
			if _, err := io.ReadFull(s, req); err != nil {
				continue
			}
			var rootID [32]byte
			copy(rootID[:], req[0:32])
			haveMask := binary.BigEndian.Uint32(req[32:36])
			n.handlePullReq(c, rootID, haveMask)
		}
	}
}

func sendChunk(conn quic.Connection, f ChunkFrame) {
	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	hdr := make([]byte, 59)
	hdr[0] = MsgChunk
	copy(hdr[1:33], f.RootID[:])
	binary.BigEndian.PutUint64(hdr[33:41], f.Slot)
	binary.BigEndian.PutUint32(hdr[41:45], f.AggID)
	hdr[45] = f.ChunkIdx
	hdr[46] = f.Height
	binary.BigEndian.PutUint64(hdr[47:55], uint64(f.SendNs))
	binary.BigEndian.PutUint32(hdr[55:59], uint32(len(f.Payload)))
	_, _ = stream.Write(hdr)
	_, _ = stream.Write(f.Payload)
}

func sendPullReq(conn quic.Connection, rootID [32]byte, haveMask uint32) {
	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	buf := make([]byte, 37)
	buf[0] = MsgPullReq
	copy(buf[1:33], rootID[:])
	binary.BigEndian.PutUint32(buf[33:37], haveMask)
	_, _ = stream.Write(buf)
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
			node.addPeer(conn)
			go node.serveConn(conn)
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
				node.addPeer(conn)
				go node.serveConn(conn)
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

		node.mu.Lock()
		node.verifiedRoots[rootID] = true
		node.sendNs[rootID] = sendNs
		node.slotOf[rootID] = 1
		node.aggOf[rootID] = 1
		node.chunks[rootID] = make(map[uint8][]byte)
		for j := 0; j < TotalShards; j++ {
			node.chunks[rootID][uint8(j)] = shards[j]
		}
		node.decoded[rootID] = true
		node.mu.Unlock()

		for j := 0; j < TotalShards; j++ {
			f := ChunkFrame{
				RootID:   rootID,
				Slot:     1,
				AggID:    1,
				ChunkIdx: uint8(j),
				Height:   6,
				SendNs:   sendNs,
				Payload:  shards[j],
			}
			for _, peer := range node.selectTreeChildren(uint8(j), 6) {
				go sendChunk(peer, f)
			}
		}
		fmt.Printf("ORIGIN_SENT node=%d slot=1\n", node.ID)
	}

	select {}
}
