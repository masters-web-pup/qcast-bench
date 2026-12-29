package main

import (
	"bytes"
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
	"sync/atomic"
	"time"

	"github.com/klauspost/reedsolomon"
	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/sha3"
)

const (
	MaxPushHeight       = 6
	RMaxRoots           = 2
	UntrBudgetPerPrefix = 4
	VerifierCores       = 4
	MaxRepairPerRoot    = 32
	MsgChunk            = 1
	MsgPullReq          = 2
	MsgFullProof        = 3
)

type shadowConn struct{ net.PacketConn }

type ChunkFrame struct {
	RootID   [32]byte
	Slot     uint64
	AggID    uint32
	PrefixID uint16
	ChunkIdx uint8
	Height   uint8
	SendNs   int64
	SigValid uint8
	Payload  []byte
}

type verifJob struct {
	conn     quic.Connection
	frame    ChunkFrame
	preDebit bool
}

type pendingItem struct {
	conn  quic.Connection
	frame ChunkFrame
}

type RelayNode struct {
	ID             uint32
	Mode           string
	IsDC           bool
	IsVictim       bool
	IsHonestChurn  bool
	ByzWithhold    bool
	SybilFlood     bool
	SybilReconnect bool
	PrefixID       uint16
	NoDosGate      bool
	DataShards     int
	ParityShards   int
	TotalShards    int
	ChunkSize      int
	paceSem        chan struct{}
	mu             sync.Mutex
	verifiedRoots  map[[32]byte]bool
	inFlightRoots  map[[32]byte]bool
	pendingChunks  map[[32]byte][]pendingItem
	rejectedRoots  map[[32]byte]bool
	bannedAgg      map[uint32]bool
	bannedPeers    map[quic.Connection]bool
	prefixInvalid  map[uint16]int
	rootCount      map[uint64]int
	chunks         map[[32]byte]map[uint8][]byte
	maxFwdH        map[[32]byte]map[uint8]uint8
	fwdCount       map[[32]byte]map[uint8]uint8
	fwdSenders     map[[32]byte]map[uint8]map[quic.Connection]bool
	peerChunkH     map[[32]byte]map[uint8]map[quic.Connection]uint8
	sendNs         map[[32]byte]int64
	slotOf         map[[32]byte]uint64
	aggOf          map[[32]byte]uint32
	decoded        map[[32]byte]bool
	repairArmed    map[[32]byte]bool
	repairServed   map[[32]byte]int
	peers          []quic.Connection
	rs             reedsolomon.Encoder
	verifCh        chan verifJob
	egressBytes    atomic.Uint64
	pullSent       atomic.Uint64
	pullServed     atomic.Uint64
	sigVerifies    atomic.Uint64
	sigDropped     atomic.Uint64
	sigVerifyUs    atomic.Uint64
}

func NewRelayNode(id uint32, mode string, isDC, isVictim, isChurn, byz, sybil, sybilReconn, noDos bool, prefixID uint16, upMbps int) *RelayNode {
	dataShards, parityShards := 16, 4
	if mode == "seacast" {
		dataShards, parityShards = 17, 17
	}
	totalShards := dataShards + parityShards
	chunkSize := (256 * 1024) / dataShards
	if (256*1024)%dataShards != 0 {
		chunkSize++
	}
	enc, err := reedsolomon.New(dataShards, parityShards)
	if err != nil {
		log.Fatal(err)
	}
	var paceSem chan struct{}
	if mode == "seacast" && upMbps > 0 {
		windowBytes := (upMbps * 1000000 / 8) * 130 / 1000
		slots := windowBytes / chunkSize
		if slots < 1 {
			slots = 1
		}
		paceSem = make(chan struct{}, slots)
	}
	n := &RelayNode{
		ID:             id,
		Mode:           mode,
		IsDC:           isDC,
		IsVictim:       isVictim,
		IsHonestChurn:  isChurn,
		ByzWithhold:    byz,
		SybilFlood:     sybil,
		SybilReconnect: sybilReconn,
		PrefixID:       prefixID,
		NoDosGate:      noDos,
		DataShards:     dataShards,
		ParityShards:   parityShards,
		TotalShards:    totalShards,
		ChunkSize:      chunkSize,
		paceSem:        paceSem,
		verifiedRoots:  make(map[[32]byte]bool),
		inFlightRoots:  make(map[[32]byte]bool),
		pendingChunks:  make(map[[32]byte][]pendingItem),
		rejectedRoots:  make(map[[32]byte]bool),
		bannedAgg:      make(map[uint32]bool),
		bannedPeers:    make(map[quic.Connection]bool),
		prefixInvalid:  make(map[uint16]int),
		rootCount:      make(map[uint64]int),
		chunks:         make(map[[32]byte]map[uint8][]byte),
		maxFwdH:        make(map[[32]byte]map[uint8]uint8),
		fwdCount:       make(map[[32]byte]map[uint8]uint8),
		fwdSenders:     make(map[[32]byte]map[uint8]map[quic.Connection]bool),
		peerChunkH:     make(map[[32]byte]map[uint8]map[quic.Connection]uint8),
		sendNs:         make(map[[32]byte]int64),
		slotOf:         make(map[[32]byte]uint64),
		aggOf:          make(map[[32]byte]uint32),
		decoded:        make(map[[32]byte]bool),
		repairArmed:    make(map[[32]byte]bool),
		repairServed:   make(map[[32]byte]int),
		rs:             enc,
		verifCh:        make(chan verifJob, 16384),
	}
	for i := 0; i < VerifierCores; i++ {
		go n.verifWorker()
	}
	return n
}

func (n *RelayNode) verifWorker() {
	for job := range n.verifCh {
		f := job.frame
		key := (f.Slot << 32) | uint64(f.AggID)

		n.mu.Lock()
		if n.rejectedRoots[f.RootID] || n.bannedAgg[f.AggID] {
			delete(n.inFlightRoots, f.RootID)
			delete(n.pendingChunks, f.RootID)
			if job.preDebit && n.prefixInvalid[f.PrefixID] > 0 {
				n.prefixInvalid[f.PrefixID]--
			}
			n.mu.Unlock()
			continue
		}
		if n.verifiedRoots[f.RootID] {
			delete(n.inFlightRoots, f.RootID)
			queued := n.pendingChunks[f.RootID]
			delete(n.pendingChunks, f.RootID)
			if job.preDebit && n.prefixInvalid[f.PrefixID] > 0 {
				n.prefixInvalid[f.PrefixID]--
			}
			n.mu.Unlock()
			n.processVerifiedChunk(job.conn, f)
			for _, item := range queued {
				n.processVerifiedChunk(item.conn, item.frame)
			}
			continue
		}
		if !n.NoDosGate && (n.bannedPeers[job.conn] || n.rootCount[key] >= RMaxRoots) {
			delete(n.inFlightRoots, f.RootID)
			delete(n.pendingChunks, f.RootID)
			if job.preDebit && n.prefixInvalid[f.PrefixID] > 0 {
				n.prefixInvalid[f.PrefixID]--
			}
			n.mu.Unlock()
			n.sigDropped.Add(1)
			continue
		}
		n.mu.Unlock()

		time.Sleep(1 * time.Millisecond)
		n.sigVerifies.Add(1)
		n.sigVerifyUs.Add(1000)

		if f.SigValid == 0 {
			n.mu.Lock()
			delete(n.inFlightRoots, f.RootID)
			delete(n.pendingChunks, f.RootID)
			if !n.NoDosGate {
				n.bannedPeers[job.conn] = true
			}
			n.mu.Unlock()
			if !n.NoDosGate {
				_ = job.conn.CloseWithError(1, "invalid_sig")
			}
			continue
		}

		n.mu.Lock()
		delete(n.inFlightRoots, f.RootID)
		queued := n.pendingChunks[f.RootID]
		delete(n.pendingChunks, f.RootID)
		if job.preDebit && n.prefixInvalid[f.PrefixID] > 0 {
			n.prefixInvalid[f.PrefixID]--
		}
		if !n.verifiedRoots[f.RootID] {
			if !n.NoDosGate && n.rootCount[key] >= RMaxRoots {
				n.mu.Unlock()
				n.sigDropped.Add(1)
				continue
			}
			n.verifiedRoots[f.RootID] = true
			n.rootCount[key]++
			n.sendNs[f.RootID] = f.SendNs
			n.slotOf[f.RootID] = f.Slot
			n.aggOf[f.RootID] = f.AggID
		}
		n.mu.Unlock()

		n.processVerifiedChunk(job.conn, f)
		for _, item := range queued {
			n.processVerifiedChunk(item.conn, item.frame)
		}
	}
}

func (n *RelayNode) addPeer(conn quic.Connection) {
	n.mu.Lock()
	n.peers = append(n.peers, conn)
	n.mu.Unlock()
}

func computeMerkleRoot(shards [][]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	for _, s := range shards {
		sh := sha3.NewLegacyKeccak256()
		sh.Write(s)
		h.Write(sh.Sum(nil))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (n *RelayNode) verifyLeaf(payload []byte) [32]byte {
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
	fanout := 1
	if n.Mode == "seacast" {
		if n.IsDC {
			fanout = 4
		} else {
			fanout = 2
		}
	} else {
		if n.IsDC {
			fanout = 4
		} else {
			fanout = 1
		}
	}
	if fanout > len(n.peers) {
		fanout = len(n.peers)
	}
	start := (int(n.ID) + int(chunkIdx)) % len(n.peers)
	out := make([]quic.Connection, 0, fanout)
	for i := 0; i < fanout; i++ {
		p := n.peers[(start+i)%len(n.peers)]
		if !n.bannedPeers[p] {
			out = append(out, p)
		}
	}
	return out
}

func (n *RelayNode) armRepairTimer(rootID [32]byte) {
	if n.ByzWithhold || n.SybilFlood {
		return
	}
	go func() {
		for attempt := 0; attempt < 6; attempt++ {
			n.mu.Lock()
			activeRoots := 0
			for r := range n.verifiedRoots {
				if !n.decoded[r] && !n.rejectedRoots[r] {
					activeRoots++
				}
			}
			n.mu.Unlock()
			if activeRoots < 1 {
				activeRoots = 1
			}
			waitMs := 250 + 120*(activeRoots-1) + attempt*100
			if waitMs > 1200 {
				waitMs = 1200
			}
			time.Sleep(time.Duration(waitMs) * time.Millisecond)

			n.mu.Lock()
			if n.decoded[rootID] || n.rejectedRoots[rootID] {
				n.mu.Unlock()
				return
			}
			var haveMask uint64
			for idx := range n.chunks[rootID] {
				haveMask |= (uint64(1) << idx)
			}
			peersCopy := make([]quic.Connection, 0, len(n.peers))
			for _, p := range n.peers {
				if !n.bannedPeers[p] {
					peersCopy = append(peersCopy, p)
				}
			}
			n.mu.Unlock()

			if len(peersCopy) == 0 {
				continue
			}
			n.pullSent.Add(1)
			for i := 0; i < 2 && i < len(peersCopy); i++ {
				p := peersCopy[(attempt*2+i)%len(peersCopy)]
				go n.sendPullReq(p, rootID, haveMask)
			}
		}
	}()
}

func (n *RelayNode) handlePullReq(conn quic.Connection, rootID [32]byte, haveMask uint64) {
	if n.ByzWithhold || n.SybilFlood {
		return
	}
	n.mu.Lock()
	if n.bannedPeers[conn] || n.rejectedRoots[rootID] || n.repairServed[rootID] >= MaxRepairPerRoot {
		n.mu.Unlock()
		return
	}
	cmap := n.chunks[rootID]
	if cmap == nil {
		n.mu.Unlock()
		return
	}
	budget := MaxRepairPerRoot - n.repairServed[rootID]
	if budget > 4 {
		budget = 4
	}
	var toSend []ChunkFrame
	for idx, data := range cmap {
		if (haveMask & (uint64(1) << idx)) == 0 {
			toSend = append(toSend, ChunkFrame{
				RootID:   rootID,
				Slot:     n.slotOf[rootID],
				AggID:    n.aggOf[rootID],
				PrefixID: n.PrefixID,
				ChunkIdx: idx,
				Height:   0,
				SendNs:   n.sendNs[rootID],
				SigValid: 1,
				Payload:  data,
			})
			if len(toSend) >= budget {
				break
			}
		}
	}
	n.repairServed[rootID] += len(toSend)
	n.mu.Unlock()

	if len(toSend) > 0 {
		n.pullServed.Add(uint64(len(toSend)))
	}
	for _, f := range toSend {
		go n.sendChunk(conn, f)
	}
}

func (n *RelayNode) handleChunk(conn quic.Connection, f ChunkFrame) {
	if len(f.Payload) != n.ChunkSize || int(f.ChunkIdx) >= n.TotalShards || f.Height > MaxPushHeight {
		return
	}
	if n.ByzWithhold || n.SybilFlood {
		return
	}

	key := (f.Slot << 32) | uint64(f.AggID)
	n.mu.Lock()
	if n.rejectedRoots[f.RootID] || n.bannedAgg[f.AggID] {
		n.mu.Unlock()
		return
	}
	if n.verifiedRoots[f.RootID] {
		n.mu.Unlock()
		n.processVerifiedChunk(conn, f)
		return
	}
	if n.inFlightRoots[f.RootID] {
		if len(n.pendingChunks[f.RootID]) < n.TotalShards {
			n.pendingChunks[f.RootID] = append(n.pendingChunks[f.RootID], pendingItem{conn: conn, frame: f})
		}
		n.mu.Unlock()
		return
	}
	preDebit := false
	if !n.NoDosGate {
		if n.bannedPeers[conn] || n.rootCount[key] >= RMaxRoots || n.prefixInvalid[f.PrefixID] >= UntrBudgetPerPrefix {
			n.mu.Unlock()
			n.sigDropped.Add(1)
			return
		}
		n.prefixInvalid[f.PrefixID]++
		preDebit = true
	}
	n.inFlightRoots[f.RootID] = true
	n.mu.Unlock()

	select {
	case n.verifCh <- verifJob{conn: conn, frame: f, preDebit: preDebit}:
	default:
		n.mu.Lock()
		delete(n.inFlightRoots, f.RootID)
		delete(n.pendingChunks, f.RootID)
		if preDebit && n.prefixInvalid[f.PrefixID] > 0 {
			n.prefixInvalid[f.PrefixID]--
		}
		n.mu.Unlock()
		n.sigDropped.Add(1)
	}
}

func (n *RelayNode) processVerifiedChunk(conn quic.Connection, f ChunkFrame) {
	_ = n.verifyLeaf(f.Payload)

	n.mu.Lock()
	if n.rejectedRoots[f.RootID] || n.bannedAgg[f.AggID] || n.bannedPeers[conn] {
		n.mu.Unlock()
		return
	}
	if !n.repairArmed[f.RootID] {
		n.repairArmed[f.RootID] = true
		n.armRepairTimer(f.RootID)
	}
	if n.chunks[f.RootID] == nil {
		n.chunks[f.RootID] = make(map[uint8][]byte)
		n.maxFwdH[f.RootID] = make(map[uint8]uint8)
		n.fwdCount[f.RootID] = make(map[uint8]uint8)
	}
	if n.peerChunkH[f.RootID] == nil {
		n.peerChunkH[f.RootID] = make(map[uint8]map[quic.Connection]uint8)
		n.fwdSenders[f.RootID] = make(map[uint8]map[quic.Connection]bool)
	}
	if n.peerChunkH[f.RootID][f.ChunkIdx] == nil {
		n.peerChunkH[f.RootID][f.ChunkIdx] = make(map[quic.Connection]uint8)
		n.fwdSenders[f.RootID][f.ChunkIdx] = make(map[quic.Connection]bool)
	}

	if prevH, seen := n.peerChunkH[f.RootID][f.ChunkIdx][conn]; seen && f.Height > prevH {
		n.bannedPeers[conn] = true
		n.mu.Unlock()
		_ = conn.CloseWithError(2, "ascending_h_replay")
		return
	}
	n.peerChunkH[f.RootID][f.ChunkIdx][conn] = f.Height

	isNewChunk := false
	if _, exists := n.chunks[f.RootID][f.ChunkIdx]; !exists {
		n.chunks[f.RootID][f.ChunkIdx] = f.Payload
		isNewChunk = true
	}

	shouldForward := false
	if f.Height > 0 && !n.decoded[f.RootID] && f.Height > n.maxFwdH[f.RootID][f.ChunkIdx] &&
		n.fwdCount[f.RootID][f.ChunkIdx] < MaxPushHeight && !n.fwdSenders[f.RootID][f.ChunkIdx][conn] {
		n.maxFwdH[f.RootID][f.ChunkIdx] = f.Height
		n.fwdCount[f.RootID][f.ChunkIdx]++
		n.fwdSenders[f.RootID][f.ChunkIdx][conn] = true
		shouldForward = true
	}

	count := len(n.chunks[f.RootID])
	alreadyDec := n.decoded[f.RootID]
	n.mu.Unlock()

	if shouldForward {
		next := f
		next.Height = f.Height - 1
		for _, peer := range n.selectTreeChildren(f.ChunkIdx, f.Height) {
			go n.sendChunk(peer, next)
		}
	}

	if isNewChunk && count == n.DataShards && !alreadyDec {
		n.mu.Lock()
		if n.decoded[f.RootID] {
			n.mu.Unlock()
			return
		}
		n.decoded[f.RootID] = true
		shards := make([][]byte, n.TotalShards)
		for idx, data := range n.chunks[f.RootID] {
			buf := make([]byte, len(data))
			copy(buf, data)
			shards[idx] = buf
		}
		n.mu.Unlock()

		if err := n.rs.Reconstruct(shards); err != nil {
			n.mu.Lock()
			n.rejectedRoots[f.RootID] = true
			n.bannedAgg[f.AggID] = true
			n.mu.Unlock()
			return
		}
		reRoot := computeMerkleRoot(shards)
		if !bytes.Equal(reRoot[:], f.RootID[:]) {
			n.mu.Lock()
			n.rejectedRoots[f.RootID] = true
			n.bannedAgg[f.AggID] = true
			n.mu.Unlock()
			return
		}
		elapsedMs := float64(time.Now().UnixNano()-f.SendNs) / 1e6
		fmt.Printf("DECODED node=%d slot=%d agg=%d churn=%v latency_ms=%.2f\n", n.ID, f.Slot, f.AggID, n.IsHonestChurn, elapsedMs)
	}
}

func (n *RelayNode) handleFullProof(rootID [32]byte, slot uint64, aggID uint32, sendNs int64, payload []byte) {
	if n.ByzWithhold || n.SybilFlood {
		return
	}
	n.mu.Lock()
	if n.decoded[rootID] {
		n.mu.Unlock()
		return
	}
	n.decoded[rootID] = true
	peersCopy := append([]quic.Connection(nil), n.peers...)
	n.mu.Unlock()

	elapsedMs := float64(time.Now().UnixNano()-sendNs) / 1e6
	fmt.Printf("DECODED node=%d slot=%d agg=%d churn=%v latency_ms=%.2f\n", n.ID, slot, aggID, n.IsHonestChurn, elapsedMs)

	limit := 8
	if len(peersCopy) < limit {
		limit = len(peersCopy)
	}
	for i := 0; i < limit; i++ {
		go n.sendFullProof(peersCopy[i], rootID, slot, aggID, sendNs, payload)
	}
}

func (n *RelayNode) serveStream(c quic.Connection, s quic.ReceiveStream) {
	tbuf := make([]byte, 1)
	for {
		if _, err := io.ReadFull(s, tbuf); err != nil {
			return
		}
		switch tbuf[0] {
		case MsgChunk:
			hdr := make([]byte, 61)
			if _, err := io.ReadFull(s, hdr); err != nil {
				return
			}
			var f ChunkFrame
			copy(f.RootID[:], hdr[0:32])
			f.Slot = binary.BigEndian.Uint64(hdr[32:40])
			f.AggID = binary.BigEndian.Uint32(hdr[40:44])
			f.PrefixID = binary.BigEndian.Uint16(hdr[44:46])
			f.ChunkIdx = hdr[46]
			f.Height = hdr[47]
			f.SendNs = int64(binary.BigEndian.Uint64(hdr[48:56]))
			plen := binary.BigEndian.Uint32(hdr[56:60])
			f.SigValid = hdr[60]
			f.Payload = make([]byte, plen)
			if _, err := io.ReadFull(s, f.Payload); err != nil {
				return
			}
			n.handleChunk(c, f)

		case MsgPullReq:
			req := make([]byte, 40)
			if _, err := io.ReadFull(s, req); err != nil {
				return
			}
			var rootID [32]byte
			copy(rootID[:], req[0:32])
			haveMask := binary.BigEndian.Uint64(req[32:40])
			n.handlePullReq(c, rootID, haveMask)

		case MsgFullProof:
			hdr := make([]byte, 56)
			if _, err := io.ReadFull(s, hdr); err != nil {
				return
			}
			var rootID [32]byte
			copy(rootID[:], hdr[0:32])
			slot := binary.BigEndian.Uint64(hdr[32:40])
			aggID := binary.BigEndian.Uint32(hdr[40:44])
			sendNs := int64(binary.BigEndian.Uint64(hdr[44:52]))
			plen := binary.BigEndian.Uint32(hdr[52:56])
			payload := make([]byte, plen)
			if _, err := io.ReadFull(s, payload); err != nil {
				return
			}
			n.handleFullProof(rootID, slot, aggID, sendNs, payload)
		default:
			return
		}
	}
}

func (n *RelayNode) serveConn(c quic.Connection) {
	for {
		s, err := c.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		go n.serveStream(c, s)
	}
}

func (n *RelayNode) sendChunk(conn quic.Connection, f ChunkFrame) {
	if n.paceSem != nil {
		n.paceSem <- struct{}{}
		defer func() { <-n.paceSem }()
	}
	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	hdr := make([]byte, 62)
	hdr[0] = MsgChunk
	copy(hdr[1:33], f.RootID[:])
	binary.BigEndian.PutUint64(hdr[33:41], f.Slot)
	binary.BigEndian.PutUint32(hdr[41:45], f.AggID)
	binary.BigEndian.PutUint16(hdr[45:47], f.PrefixID)
	hdr[47] = f.ChunkIdx
	hdr[48] = f.Height
	binary.BigEndian.PutUint64(hdr[49:57], uint64(f.SendNs))
	binary.BigEndian.PutUint32(hdr[57:61], uint32(len(f.Payload)))
	hdr[61] = f.SigValid
	w1, _ := stream.Write(hdr)
	w2, _ := stream.Write(f.Payload)
	n.egressBytes.Add(uint64(w1 + w2))
}

func (n *RelayNode) sendPullReq(conn quic.Connection, rootID [32]byte, haveMask uint64) {
	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	buf := make([]byte, 41)
	buf[0] = MsgPullReq
	copy(buf[1:33], rootID[:])
	binary.BigEndian.PutUint64(buf[33:41], haveMask)
	w, _ := stream.Write(buf)
	n.egressBytes.Add(uint64(w))
}

func (n *RelayNode) sendFullProof(conn quic.Connection, rootID [32]byte, slot uint64, aggID uint32, sendNs int64, payload []byte) {
	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	hdr := make([]byte, 57)
	hdr[0] = MsgFullProof
	copy(hdr[1:33], rootID[:])
	binary.BigEndian.PutUint64(hdr[33:41], slot)
	binary.BigEndian.PutUint32(hdr[41:45], aggID)
	binary.BigEndian.PutUint64(hdr[45:53], uint64(sendNs))
	binary.BigEndian.PutUint32(hdr[53:57], uint32(len(payload)))
	w1, _ := stream.Write(hdr)
	w2, _ := stream.Write(payload)
	n.egressBytes.Add(uint64(w1 + w2))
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
	isDC := flag.Bool("dc", false, "datacenter relay tier (1 Gbps)")
	isVictim := flag.Bool("victim", false, "victim DC relay targeted by Sybil flood")
	isChurn := flag.Bool("honest-churn", false, "honest peer joining mid-flood")
	byzWithhold := flag.Bool("byz-withhold", false, "Byzantine withholding node")
	sybilFlood := flag.Bool("sybil-flood", false, "Sybil distinct-root flooder")
	sybilReconn := flag.Bool("sybil-reconnect", false, "Sybil reconnects after disconnect")
	prefixID := flag.Uint("prefix-id", 1, "simulated /24 prefix ID")
	noDosGate := flag.Bool("no-dos-gate", false, "disable Stage-1 DoS admission gate")
	mode := flag.String("mode", "qcast", "qcast, gossipsub, or seacast")
	proofs := flag.Int("proofs", 1, "number of 256 KiB proofs")
	staggerBatch := flag.Int("stagger-batch", 0, "proofs emitted per staggered wave")
	staggerMs := flag.Int("stagger-ms", 0, "delay in ms between staggered waves")
	upMbps := flag.Int("up-mbps", 25, "uplink bandwidth in Mbps for SEACAST 130 ms pacing window")
	flag.Parse()

	node := NewRelayNode(uint32(*id), *mode, *isDC, *isVictim, *isChurn, *byzWithhold, *sybilFlood, *sybilReconn, *noDosGate, uint16(*prefixID), *upMbps)
	tlsCfg := generateSelfSignedTLS()
	qCfg := &quic.Config{
		MaxIdleTimeout:          60 * time.Second,
		MaxIncomingUniStreams:   100000,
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

	if *isChurn {
		time.Sleep(6700 * time.Millisecond)
	} else {
		time.Sleep(3 * time.Second)
	}

	peerAddrs := []string{}
	if *peersFlag != "" {
		for _, addr := range strings.Split(*peersFlag, ",") {
			addr = strings.TrimSpace(addr)
			if addr != "" {
				peerAddrs = append(peerAddrs, addr)
			}
		}
	}

	if !*sybilFlood {
		for _, addr := range peerAddrs {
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

	go func() {
		time.Sleep(16 * time.Second)
		fmt.Printf("STATS node=%d mode=%s dc=%v victim=%v churn=%v egress_bytes=%d pull_sent=%d pull_served=%d sig_verifies=%d sig_dropped=%d sig_verify_us=%d\n",
			node.ID, node.Mode, node.IsDC, node.IsVictim, node.IsHonestChurn, node.egressBytes.Load(),
			node.pullSent.Load(), node.pullServed.Load(),
			node.sigVerifies.Load(), node.sigDropped.Load(), node.sigVerifyUs.Load())
	}()

	if *sybilFlood {
		time.Sleep(3500 * time.Millisecond)
		junk := make([]byte, node.ChunkSize)
		_, _ = rand.Read(junk)

		for _, addr := range peerAddrs {
			go func(target string) {
				raddr, err := net.ResolveUDPAddr("udp4", target)
				if err != nil {
					return
				}
				rounds := 1
				if *sybilReconn {
					rounds = 20
				}
				var seq uint64
				for r := 0; r < rounds; r++ {
					conn, err := tr.Dial(context.Background(), raddr, tlsCfg, qCfg)
					if err != nil {
						time.Sleep(50 * time.Millisecond)
						continue
					}
					stream, err := conn.OpenUniStreamSync(context.Background())
					if err != nil {
						_ = conn.CloseWithError(0, "")
						continue
					}
					hdr := make([]byte, 62)
					hdr[0] = MsgChunk
					binary.BigEndian.PutUint64(hdr[33:41], 1)
					binary.BigEndian.PutUint32(hdr[41:45], 1)
					binary.BigEndian.PutUint16(hdr[45:47], node.PrefixID)
					hdr[47] = 0
					hdr[48] = 1
					binary.BigEndian.PutUint32(hdr[57:61], uint32(node.ChunkSize))
					hdr[61] = 0
					burst := 50
					if !*sybilReconn {
						burst = 1000
					}
					for i := 0; i < burst; i++ {
						seq++
						binary.BigEndian.PutUint64(hdr[1:9], uint64(node.ID))
						binary.BigEndian.PutUint64(hdr[9:17], seq)
						binary.BigEndian.PutUint64(hdr[49:57], uint64(time.Now().UnixNano()))
						w1, err1 := stream.Write(hdr)
						if err1 != nil {
							break
						}
						w2, err2 := stream.Write(junk)
						if err2 != nil {
							break
						}
						node.egressBytes.Add(uint64(w1 + w2))
					}
					_ = stream.Close()
					_ = conn.CloseWithError(0, "")
					time.Sleep(50 * time.Millisecond)
				}
			}(addr)
		}
		select {}
	}

	if *isOrigin {
		time.Sleep(4 * time.Second)
		for pIdx := 0; pIdx < *proofs; pIdx++ {
			if *staggerBatch > 0 && *staggerMs > 0 && pIdx > 0 && pIdx%*staggerBatch == 0 {
				time.Sleep(time.Duration(*staggerMs) * time.Millisecond)
			}
			proof := make([]byte, node.DataShards*node.ChunkSize)
			_, _ = rand.Read(proof)
			sendNs := time.Now().UnixNano()
			aggID := uint32(pIdx + 1)

			if *mode == "gossipsub" {
				var rootID [32]byte
				_, _ = rand.Read(rootID[:])
				node.mu.Lock()
				node.decoded[rootID] = true
				peersCopy := append([]quic.Connection(nil), node.peers...)
				node.mu.Unlock()
				limit := 8
				if len(peersCopy) < limit {
					limit = len(peersCopy)
				}
				for i := 0; i < limit; i++ {
					go node.sendFullProof(peersCopy[i], rootID, 1, aggID, sendNs, proof[:256*1024])
				}
			} else {
				shards, _ := node.rs.Split(proof)
				_ = node.rs.Encode(shards)
				rootID := computeMerkleRoot(shards)

				node.mu.Lock()
				node.verifiedRoots[rootID] = true
				node.sendNs[rootID] = sendNs
				node.slotOf[rootID] = 1
				node.aggOf[rootID] = aggID
				node.chunks[rootID] = make(map[uint8][]byte)
				node.maxFwdH[rootID] = make(map[uint8]uint8)
				node.fwdCount[rootID] = make(map[uint8]uint8)
				node.fwdSenders[rootID] = make(map[uint8]map[quic.Connection]bool)
				node.peerChunkH[rootID] = make(map[uint8]map[quic.Connection]uint8)
				for j := 0; j < node.TotalShards; j++ {
					node.chunks[rootID][uint8(j)] = shards[j]
					node.maxFwdH[rootID][uint8(j)] = MaxPushHeight
					node.fwdCount[rootID][uint8(j)] = MaxPushHeight
				}
				node.decoded[rootID] = true
				peersCopy := append([]quic.Connection(nil), node.peers...)
				node.mu.Unlock()

				fan := 8
				if fan > len(peersCopy) {
					fan = len(peersCopy)
				}
				for j := 0; j < node.TotalShards; j++ {
					f := ChunkFrame{
						RootID:   rootID,
						Slot:     1,
						AggID:    aggID,
						PrefixID: node.PrefixID,
						ChunkIdx: uint8(j),
						Height:   MaxPushHeight,
						SendNs:   sendNs,
						SigValid: 1,
						Payload:  shards[j],
					}
					for i := 0; i < fan; i++ {
						go node.sendChunk(peersCopy[(j+i)%len(peersCopy)], f)
					}
				}
			}
		}
		fmt.Printf("ORIGIN_SENT node=%d mode=%s proofs=%d\n", node.ID, *mode, *proofs)
	}

	select {}
}
