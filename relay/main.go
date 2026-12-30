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
	mrand "math/rand"
	"net"
	"strconv"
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
	MaxPendingPerRoot   = 4
	MeshPendingReserve  = 2
	MaxOrphanPerPeer    = 4
	MaxOrphanGlobal     = 256
	MsgChunk            = 1
	MsgPullReq          = 2
	MsgFullProof        = 3
	MsgFlight           = 4
)

type shadowConn struct{ net.PacketConn }

type ChunkFrame struct {
	RootID    [32]byte
	Slot      uint64
	AggID     uint32
	PrefixID  uint16
	ChunkIdx  uint8
	Height    uint8
	SendNs    int64
	SigValid  uint8
	HasHeader uint8
	Payload   []byte
}

type verifJob struct {
	conn        quic.Connection
	frame       ChunkFrame
	preDebit    bool
	reservedKey uint64
}

type pendingItem struct {
	conn   quic.Connection
	frame  ChunkFrame
	isMesh bool
}

type RelayNode struct {
	ID              uint32
	Seed            int64
	Mode            string
	IsDC            bool
	IsOrigin        bool
	IsVictim        bool
	IsHonestChurn   bool
	ByzWithhold     bool
	ByzHRace        bool
	ByzStall15      bool
	SybilFlood      bool
	SybilReconnect  bool
	PrefixID        uint16
	NoDosGate       bool
	SharedCPU       bool
	StopOnDecode    bool
	SeacastFDC      int
	SeacastCancel   bool
	ChurnPct        float64
	WarmPool        bool
	MLDSAProfile    string
	IsMLDSAChurn    bool
	DataShards      int
	ParityShards    int
	TotalShards     int
	ChunkSize       int
	startTime       time.Time
	paceSem         chan struct{}
	cpuSem          chan struct{}
	mu              sync.Mutex
	verifiedRoots   map[[32]byte]bool
	inFlightRoots   map[[32]byte]bool
	inFlightAgg     map[uint64]int
	pendingChunks   map[[32]byte][]pendingItem
	orphanCountPeer map[quic.Connection]int
	orphanTotal     int
	orphanChunks    map[[32]byte][]pendingItem
	rejectedRoots   map[[32]byte]bool
	bannedAgg       map[uint32]bool
	bannedPeers     map[quic.Connection]bool
	merkleStrikes   map[quic.Connection]int
	meshConns       map[quic.Connection]bool
	prefixInvalid   map[uint16]int
	rootCount       map[uint64]int
	chunks          map[[32]byte]map[uint8][]byte
	maxFwdH         map[[32]byte]map[uint8]uint8
	fwdLowOut       map[[32]byte]int
	fwdHighOut      map[[32]byte]int
	sentChildren    map[[32]byte]map[uint8]map[quic.Connection]bool
	peerChunkH      map[[32]byte]map[uint8]map[quic.Connection]uint8
	peerHas         map[[32]byte]map[uint8]map[quic.Connection]bool
	sentHeader      map[[32]byte]map[quic.Connection]bool
	mldsaDelayed    map[[32]byte]bool
	sendNs          map[[32]byte]int64
	slotOf          map[[32]byte]uint64
	aggOf           map[[32]byte]uint32
	decoded         map[[32]byte]bool
	repairArmed     map[[32]byte]bool
	stalledRoots    map[[32]byte]bool
	repairServed    map[[32]byte]int
	peers           []quic.Connection
	rs              reedsolomon.Encoder
	verifCh         chan verifJob
	egressBytes     atomic.Uint64
	pushBytes       atomic.Uint64
	pullBytes       atomic.Uint64
	flightBytes     atomic.Uint64
	pushChunks      atomic.Uint64
	pullChunks      atomic.Uint64
	skipDecoded     atomic.Uint64
	skipMaxFwd      atomic.Uint64
	skipHLow        atomic.Uint64
	stalledEvicted  atomic.Uint64
	pullSent        atomic.Uint64
	pullServed      atomic.Uint64
	sigVerifies     atomic.Uint64
	sigDropped      atomic.Uint64
	sigVerifyUs     atomic.Uint64
	hRecv           [MaxPushHeight + 1]atomic.Uint64
}

func (n *RelayNode) isByz() bool {
	return n.ByzWithhold || n.ByzHRace || n.ByzStall15 || n.SybilFlood
}

func (n *RelayNode) homeFanout() int {
	if n.Mode == "seacast" {
		return 2
	}
	return 1
}

func (n *RelayNode) dcFanout() int {
	if n.Mode == "seacast" {
		if n.SeacastFDC > 0 {
			return n.SeacastFDC
		}
		return 6
	}
	return 4
}

func (n *RelayNode) myFanout() int {
	if n.IsDC {
		return n.dcFanout()
	}
	return n.homeFanout()
}

func (n *RelayNode) flightSize() int {
	if n.MLDSAProfile == "mldsa65" {
		return 10598
	}
	if n.MLDSAProfile == "mldsa44" {
		return 8096
	}
	return 0
}

func NewRelayNode(
	id uint32, seed int64, mode string, isDC, isOrigin, isVictim, isChurn bool,
	byz, byzHRace, byzStall15, sybil, sybilReconn, noDos, sharedCPU, stopOnDecode bool,
	seacastFDC int, seacastCancel bool, churnPct float64, warmPool bool, mldsaProfile string,
	prefixID uint16, upMbps int,
) *RelayNode {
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
	rng := mrand.New(mrand.NewSource(int64(id)*997 + seed*31 + 7))
	isMLDSAChurn := false
	if churnPct > 0 && !isDC && !isOrigin && !byz && !byzHRace && !sybil && rng.Float64() < churnPct {
		isMLDSAChurn = true
	}
	n := &RelayNode{
		ID:              id,
		Seed:            seed,
		Mode:            mode,
		IsDC:            isDC,
		IsOrigin:        isOrigin,
		IsVictim:        isVictim,
		IsHonestChurn:   isChurn,
		ByzWithhold:     byz,
		ByzHRace:        byzHRace,
		ByzStall15:      byzStall15,
		SybilFlood:      sybil,
		SybilReconnect:  sybilReconn,
		PrefixID:        prefixID,
		NoDosGate:       noDos,
		SharedCPU:       sharedCPU,
		StopOnDecode:    stopOnDecode,
		SeacastFDC:      seacastFDC,
		SeacastCancel:   seacastCancel,
		ChurnPct:        churnPct,
		WarmPool:        warmPool,
		MLDSAProfile:    mldsaProfile,
		IsMLDSAChurn:    isMLDSAChurn,
		DataShards:      dataShards,
		ParityShards:    parityShards,
		TotalShards:     totalShards,
		ChunkSize:       chunkSize,
		startTime:       time.Now(),
		paceSem:         paceSem,
		cpuSem:          make(chan struct{}, VerifierCores),
		verifiedRoots:   make(map[[32]byte]bool),
		inFlightRoots:   make(map[[32]byte]bool),
		inFlightAgg:     make(map[uint64]int),
		pendingChunks:   make(map[[32]byte][]pendingItem),
		orphanCountPeer: make(map[quic.Connection]int),
		orphanChunks:    make(map[[32]byte][]pendingItem),
		rejectedRoots:   make(map[[32]byte]bool),
		bannedAgg:       make(map[uint32]bool),
		bannedPeers:     make(map[quic.Connection]bool),
		merkleStrikes:   make(map[quic.Connection]int),
		meshConns:       make(map[quic.Connection]bool),
		prefixInvalid:   make(map[uint16]int),
		rootCount:       make(map[uint64]int),
		chunks:          make(map[[32]byte]map[uint8][]byte),
		maxFwdH:         make(map[[32]byte]map[uint8]uint8),
		fwdLowOut:       make(map[[32]byte]int),
		fwdHighOut:      make(map[[32]byte]int),
		sentChildren:    make(map[[32]byte]map[uint8]map[quic.Connection]bool),
		peerChunkH:      make(map[[32]byte]map[uint8]map[quic.Connection]uint8),
		peerHas:         make(map[[32]byte]map[uint8]map[quic.Connection]bool),
		sentHeader:      make(map[[32]byte]map[quic.Connection]bool),
		mldsaDelayed:    make(map[[32]byte]bool),
		sendNs:          make(map[[32]byte]int64),
		slotOf:          make(map[[32]byte]uint64),
		aggOf:           make(map[[32]byte]uint32),
		decoded:         make(map[[32]byte]bool),
		repairArmed:     make(map[[32]byte]bool),
		stalledRoots:    make(map[[32]byte]bool),
		repairServed:    make(map[[32]byte]int),
		rs:              enc,
		verifCh:         make(chan verifJob, 16384),
	}
	for i := 0; i < VerifierCores; i++ {
		go n.verifWorker()
	}
	return n
}

func (n *RelayNode) enqueuePendingLocked(rootID [32]byte, conn quic.Connection, f ChunkFrame, isMesh bool) {
	q := n.pendingChunks[rootID]
	if len(q) < MaxPendingPerRoot {
		n.pendingChunks[rootID] = append(q, pendingItem{conn: conn, frame: f, isMesh: isMesh})
		return
	}
	if !isMesh {
		return
	}
	meshCount := 0
	for _, it := range q {
		if it.isMesh {
			meshCount++
		}
	}
	if meshCount >= MaxPendingPerRoot {
		return
	}
	for idx, it := range q {
		if !it.isMesh {
			q[idx] = pendingItem{conn: conn, frame: f, isMesh: true}
			n.pendingChunks[rootID] = q
			return
		}
	}
}

func (n *RelayNode) popNextPendingHeaderLocked(rootID [32]byte) (pendingItem, bool) {
	q := n.pendingChunks[rootID]
	for idx, it := range q {
		if it.frame.HasHeader == 1 {
			n.pendingChunks[rootID] = append(q[:idx], q[idx+1:]...)
			return it, true
		}
	}
	return pendingItem{}, false
}

func (n *RelayNode) drainPendingAndOrphansLocked(rootID [32]byte) []pendingItem {
	var out []pendingItem
	if q := n.pendingChunks[rootID]; len(q) > 0 {
		out = append(out, q...)
		delete(n.pendingChunks, rootID)
	}
	if oq := n.orphanChunks[rootID]; len(oq) > 0 {
		for _, it := range oq {
			if n.orphanCountPeer[it.conn] > 0 {
				n.orphanCountPeer[it.conn]--
			}
			if n.orphanTotal > 0 {
				n.orphanTotal--
			}
		}
		out = append(out, oq...)
		delete(n.orphanChunks, rootID)
	}
	return out
}

func (n *RelayNode) verifWorker() {
	for job := range n.verifCh {
		f := job.frame
		key := job.reservedKey

		n.mu.Lock()
		if n.rejectedRoots[f.RootID] || n.bannedAgg[f.AggID] {
			delete(n.inFlightRoots, f.RootID)
			if n.inFlightAgg[key] > 0 {
				n.inFlightAgg[key]--
			}
			_ = n.drainPendingAndOrphansLocked(f.RootID)
			if job.preDebit && n.prefixInvalid[f.PrefixID] > 0 {
				n.prefixInvalid[f.PrefixID]--
			}
			n.mu.Unlock()
			continue
		}
		if n.verifiedRoots[f.RootID] {
			delete(n.inFlightRoots, f.RootID)
			if n.inFlightAgg[key] > 0 {
				n.inFlightAgg[key]--
			}
			queued := n.drainPendingAndOrphansLocked(f.RootID)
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
			if n.inFlightAgg[key] > 0 {
				n.inFlightAgg[key]--
			}
			_ = n.drainPendingAndOrphansLocked(f.RootID)
			if job.preDebit && n.prefixInvalid[f.PrefixID] > 0 {
				n.prefixInvalid[f.PrefixID]--
			}
			n.mu.Unlock()
			n.sigDropped.Add(1)
			continue
		}
		n.mu.Unlock()

		n.cpuSem <- struct{}{}
		time.Sleep(1 * time.Millisecond)
		<-n.cpuSem
		n.sigVerifies.Add(1)
		n.sigVerifyUs.Add(1000)

		if f.SigValid == 0 {
			n.mu.Lock()
			delete(n.inFlightRoots, f.RootID)
			if n.inFlightAgg[key] > 0 {
				n.inFlightAgg[key]--
			}
			if !n.NoDosGate {
				n.bannedPeers[job.conn] = true
			}
			promoted, hasPromoted := n.popNextPendingHeaderLocked(f.RootID)
			n.mu.Unlock()
			if !n.NoDosGate {
				_ = job.conn.CloseWithError(1, "invalid_sig")
			}
			for hasPromoted {
				n.handleChunk(promoted.conn, promoted.frame)
				n.mu.Lock()
				if n.inFlightRoots[f.RootID] || n.verifiedRoots[f.RootID] {
					n.mu.Unlock()
					break
				}
				promoted, hasPromoted = n.popNextPendingHeaderLocked(f.RootID)
				n.mu.Unlock()
			}
			continue
		}

		n.mu.Lock()
		delete(n.inFlightRoots, f.RootID)
		if n.inFlightAgg[key] > 0 {
			n.inFlightAgg[key]--
		}
		queued := n.drainPendingAndOrphansLocked(f.RootID)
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

func (n *RelayNode) addPeer(conn quic.Connection, isMesh bool) {
	n.mu.Lock()
	n.peers = append(n.peers, conn)
	if isMesh {
		n.meshConns[conn] = true
	}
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
	if n.SharedCPU {
		n.cpuSem <- struct{}{}
		time.Sleep(40 * time.Microsecond)
		<-n.cpuSem
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (n *RelayNode) selectUnselectedChildrenLocked(rootID [32]byte, chunkIdx uint8, sender quic.Connection, fanout int) []quic.Connection {
	if len(n.peers) == 0 || fanout <= 0 {
		return nil
	}
	if n.sentChildren[rootID] == nil {
		n.sentChildren[rootID] = make(map[uint8]map[quic.Connection]bool)
	}
	if n.sentChildren[rootID][chunkIdx] == nil {
		n.sentChildren[rootID][chunkIdx] = make(map[quic.Connection]bool)
	}
	sent := n.sentChildren[rootID][chunkIdx]
	hasMap := n.peerHas[rootID][chunkIdx]
	start := (int(n.ID) + int(chunkIdx)) % len(n.peers)
	out := make([]quic.Connection, 0, fanout)
	for i := 0; i < len(n.peers) && len(out) < fanout; i++ {
		p := n.peers[(start+i)%len(n.peers)]
		if p == sender || n.bannedPeers[p] || sent[p] {
			continue
		}
		if n.Mode == "seacast" && n.SeacastCancel && hasMap != nil && hasMap[p] {
			continue
		}
		sent[p] = true
		out = append(out, p)
	}
	return out
}

func (n *RelayNode) armRepairTimer(rootID [32]byte) {
	if n.ByzWithhold || n.SybilFlood {
		return
	}
	go func() {
		evicted := false
		for attempt := 0; attempt < 6; attempt++ {
			n.mu.Lock()
			activeRoots := 0
			for r := range n.verifiedRoots {
				if !n.decoded[r] && !n.rejectedRoots[r] && !n.stalledRoots[r] {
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
			if attempt >= 3 && !evicted {
				n.stalledRoots[rootID] = true
				evicted = true
				n.stalledEvicted.Add(1)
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
	if n.ByzWithhold || n.SybilFlood || n.ByzStall15 {
		return
	}
	n.mu.Lock()
	if n.bannedPeers[conn] || n.rejectedRoots[rootID] || n.repairServed[rootID] >= MaxRepairPerRoot {
		n.mu.Unlock()
		return
	}
	if n.peerHas[rootID] == nil {
		n.peerHas[rootID] = make(map[uint8]map[quic.Connection]bool)
	}
	for idx := 0; idx < n.TotalShards; idx++ {
		if (haveMask & (uint64(1) << idx)) != 0 {
			u := uint8(idx)
			if n.peerHas[rootID][u] == nil {
				n.peerHas[rootID][u] = make(map[quic.Connection]bool)
			}
			n.peerHas[rootID][u][conn] = true
		}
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
				RootID:    rootID,
				Slot:      n.slotOf[rootID],
				AggID:     n.aggOf[rootID],
				PrefixID:  n.PrefixID,
				ChunkIdx:  idx,
				Height:    0,
				SendNs:    n.sendNs[rootID],
				SigValid:  1,
				HasHeader: 0,
				Payload:   data,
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
		go n.sendChunk(conn, f, true)
	}
}

func (n *RelayNode) maybeInjectMLDSAChurn(rootID [32]byte) {
	if !n.IsMLDSAChurn || n.WarmPool || n.flightSize() == 0 {
		return
	}
	n.mu.Lock()
	if n.mldsaDelayed[rootID] {
		n.mu.Unlock()
		return
	}
	n.mldsaDelayed[rootID] = true
	var target quic.Connection
	for _, p := range n.peers {
		if !n.bannedPeers[p] {
			target = p
			break
		}
	}
	n.mu.Unlock()

	if target != nil {
		go n.sendFlightBytes(target, n.flightSize())
	}
	time.Sleep(101 * time.Millisecond)
}

func (n *RelayNode) handleChunk(conn quic.Connection, f ChunkFrame) {
	if len(f.Payload) != n.ChunkSize || int(f.ChunkIdx) >= n.TotalShards || f.Height > MaxPushHeight {
		return
	}
	if n.ByzWithhold || n.SybilFlood {
		return
	}
	n.hRecv[f.Height].Add(1)

	key := (f.Slot << 32) | uint64(f.AggID)
	n.mu.Lock()
	isMesh := n.meshConns[conn]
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
		n.enqueuePendingLocked(f.RootID, conn, f, isMesh)
		n.mu.Unlock()
		return
	}
	if f.HasHeader == 0 {
		if isMesh && n.orphanCountPeer[conn] < MaxOrphanPerPeer && n.orphanTotal < MaxOrphanGlobal {
			n.orphanChunks[f.RootID] = append(n.orphanChunks[f.RootID], pendingItem{conn: conn, frame: f, isMesh: true})
			n.orphanCountPeer[conn]++
			n.orphanTotal++
		}
		n.mu.Unlock()
		return
	}
	preDebit := false
	if !n.NoDosGate {
		if n.bannedPeers[conn] || (n.rootCount[key]+n.inFlightAgg[key]) >= RMaxRoots {
			n.mu.Unlock()
			n.sigDropped.Add(1)
			return
		}
		if !isMesh {
			if n.prefixInvalid[f.PrefixID] >= UntrBudgetPerPrefix {
				n.mu.Unlock()
				n.sigDropped.Add(1)
				return
			}
			n.prefixInvalid[f.PrefixID]++
			preDebit = true
		}
	}
	n.inFlightRoots[f.RootID] = true
	n.inFlightAgg[key]++
	n.mu.Unlock()

	select {
	case n.verifCh <- verifJob{conn: conn, frame: f, preDebit: preDebit, reservedKey: key}:
	default:
		n.mu.Lock()
		delete(n.inFlightRoots, f.RootID)
		if n.inFlightAgg[key] > 0 {
			n.inFlightAgg[key]--
		}
		if preDebit && n.prefixInvalid[f.PrefixID] > 0 {
			n.prefixInvalid[f.PrefixID]--
		}
		n.mu.Unlock()
		n.sigDropped.Add(1)
	}
}

func (n *RelayNode) processVerifiedChunk(conn quic.Connection, f ChunkFrame) {
	n.maybeInjectMLDSAChurn(f.RootID)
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
	}
	if n.peerChunkH[f.RootID] == nil {
		n.peerChunkH[f.RootID] = make(map[uint8]map[quic.Connection]uint8)
	}
	if n.peerChunkH[f.RootID][f.ChunkIdx] == nil {
		n.peerChunkH[f.RootID][f.ChunkIdx] = make(map[quic.Connection]uint8)
	}
	if n.peerHas[f.RootID] == nil {
		n.peerHas[f.RootID] = make(map[uint8]map[quic.Connection]bool)
	}
	if n.peerHas[f.RootID][f.ChunkIdx] == nil {
		n.peerHas[f.RootID][f.ChunkIdx] = make(map[quic.Connection]bool)
	}
	n.peerHas[f.RootID][f.ChunkIdx][conn] = true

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

	var fwdTargets []quic.Connection
	var fwdHeight uint8
	if n.ByzHRace && isNewChunk && f.Height >= 2 {
		fan := n.myFanout()
		fwdTargets = n.selectUnselectedChildrenLocked(f.RootID, f.ChunkIdx, conn, fan)
		if f.ChunkIdx%2 == 0 {
			fwdHeight = 2
		} else {
			fwdHeight = 3
		}
	} else if f.Height == 1 {
		n.skipHLow.Add(1)
	} else if f.Height >= 2 {
		if n.StopOnDecode && n.decoded[f.RootID] {
			n.skipDecoded.Add(1)
		} else if f.Height > n.maxFwdH[f.RootID][f.ChunkIdx] {
			fan := n.myFanout()
			capPerBand := n.TotalShards * fan
			canSend := false
			if f.Height < 4 && n.fwdLowOut[f.RootID] < capPerBand {
				canSend = true
			} else if f.Height >= 4 && n.fwdHighOut[f.RootID] < capPerBand {
				canSend = true
			}
			if canSend {
				targets := n.selectUnselectedChildrenLocked(f.RootID, f.ChunkIdx, conn, fan)
				if len(targets) > 0 {
					n.maxFwdH[f.RootID][f.ChunkIdx] = f.Height
					if f.Height < 4 {
						n.fwdLowOut[f.RootID] += len(targets)
					} else {
						n.fwdHighOut[f.RootID] += len(targets)
					}
					fwdTargets = targets
					fwdHeight = f.Height - 1
				}
			} else {
				n.skipMaxFwd.Add(1)
			}
		}
	}

	count := len(n.chunks[f.RootID])
	alreadyDec := n.decoded[f.RootID]
	n.mu.Unlock()

	if len(fwdTargets) > 0 {
		next := f
		next.Height = fwdHeight
		for _, peer := range fwdTargets {
			go n.sendChunk(peer, next, false)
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

		if n.SharedCPU {
			n.cpuSem <- struct{}{}
			time.Sleep(214 * time.Microsecond)
			<-n.cpuSem
		}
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
		fmt.Printf("DECODED node=%d slot=%d agg=%d churn=%v mldsa_churn=%v latency_ms=%.2f\n",
			n.ID, f.Slot, f.AggID, n.IsHonestChurn, n.IsMLDSAChurn, elapsedMs)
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
	fmt.Printf("DECODED node=%d slot=%d agg=%d churn=%v mldsa_churn=%v latency_ms=%.2f\n",
		n.ID, slot, aggID, n.IsHonestChurn, n.IsMLDSAChurn, elapsedMs)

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
			hdr := make([]byte, 62)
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
			f.HasHeader = hdr[61]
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

		case MsgFlight:
			lbuf := make([]byte, 4)
			if _, err := io.ReadFull(s, lbuf); err != nil {
				return
			}
			flen := binary.BigEndian.Uint32(lbuf)
			if flen > 65536 {
				return
			}
			buf := make([]byte, flen)
			if _, err := io.ReadFull(s, buf); err != nil {
				return
			}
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

func (n *RelayNode) sendChunk(conn quic.Connection, f ChunkFrame, isPull bool) {
	if n.paceSem != nil {
		n.paceSem <- struct{}{}
		defer func() { <-n.paceSem }()
	}
	hasHdr := uint8(0)
	if !isPull {
		n.mu.Lock()
		if n.sentHeader[f.RootID] == nil {
			n.sentHeader[f.RootID] = make(map[quic.Connection]bool)
		}
		if !n.sentHeader[f.RootID][conn] {
			n.sentHeader[f.RootID][conn] = true
			hasHdr = 1
		}
		n.mu.Unlock()
	} else if f.HasHeader == 1 {
		hasHdr = 1
	}

	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	hdr := make([]byte, 63)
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
	hdr[62] = hasHdr
	w1, _ := stream.Write(hdr)
	w2, _ := stream.Write(f.Payload)
	tot := uint64(w1 + w2)
	n.egressBytes.Add(tot)
	if isPull {
		n.pullBytes.Add(tot)
		n.pullChunks.Add(1)
	} else {
		n.pushBytes.Add(tot)
		n.pushChunks.Add(1)
	}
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
	n.pullBytes.Add(uint64(w))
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
	tot := uint64(w1 + w2)
	n.egressBytes.Add(tot)
	n.pushBytes.Add(tot)
}

func (n *RelayNode) sendFlightBytes(conn quic.Connection, flen int) {
	stream, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()
	buf := make([]byte, 5+flen)
	buf[0] = MsgFlight
	binary.BigEndian.PutUint32(buf[1:5], uint32(flen))
	w, _ := stream.Write(buf)
	tot := uint64(w)
	n.egressBytes.Add(tot)
	n.flightBytes.Add(tot)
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
	seed := flag.Int64("seed", 42, "seed")
	listen := flag.String("listen", "0.0.0.0:5000", "UDP listen address")
	peersFlag := flag.String("peers", "", "comma-separated peer host:port list")
	isOrigin := flag.Bool("origin", false, "originate proof broadcast")
	isDC := flag.Bool("dc", false, "datacenter relay tier")
	isVictim := flag.Bool("victim", false, "victim DC relay")
	isChurn := flag.Bool("honest-churn", false, "honest churning peer")
	byzWithhold := flag.Bool("byz-withhold", false, "Byzantine withholding node")
	byzHRace := flag.Bool("byz-hrace", false, "Byzantine H=2/H=3 racer")
	byzStall15 := flag.Bool("byz-stall15", false, "emit 15 of 16 chunks on proof 0")
	sybilFlood := flag.Bool("sybil-flood", false, "Sybil distinct-root flooder")
	sybilReconn := flag.Bool("sybil-reconnect", false, "Sybil reconnects after disconnect")
	prefixID := flag.Uint("prefix-id", 1, "simulated /24 prefix ID")
	noDosGate := flag.Bool("no-dos-gate", false, "disable Stage-1 DoS gate")
	sharedCPU := flag.Bool("shared-cpu", false, "share 4-core CPU semaphore across header and relay work")
	stopOnDecode := flag.Bool("stop-on-decode", true, "halt push forwarding once decoded")
	seacastFDC := flag.Int("seacast-fdc", 6, "SEACAST DC fanout")
	seacastCancel := flag.Bool("seacast-cancel", false, "enable SEACAST haveMap push cancellation")
	churnPct := flag.Float64("churn-pct", 0.0, "fraction of home nodes simulating ML-DSA churn")
	warmPool := flag.Bool("warm-pool", false, "enable warm PQ-QUIC pool")
	mldsaProfile := flag.String("mldsa-profile", "mldsa44", "none, mldsa44, or mldsa65")
	mode := flag.String("mode", "qcast", "qcast, gossipsub, or seacast")
	proofs := flag.Int("proofs", 1, "number of 256 KiB proofs")
	staggerBatch := flag.Int("stagger-batch", 0, "proofs per staggered wave")
	staggerMs := flag.Int("stagger-ms", 0, "delay between staggered waves")
	upMbps := flag.Int("up-mbps", 25, "uplink Mbps for SEACAST pacing")
	flag.Parse()

	node := NewRelayNode(
		uint32(*id), *seed, *mode, *isDC, *isOrigin, *isVictim, *isChurn,
		*byzWithhold, *byzHRace, *byzStall15, *sybilFlood, *sybilReconn,
		*noDosGate, *sharedCPU, *stopOnDecode, *seacastFDC, *seacastCancel,
		*churnPct, *warmPool, *mldsaProfile, uint16(*prefixID), *upMbps,
	)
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
			isMesh := time.Since(node.startTime) < 5500*time.Millisecond
			node.addPeer(conn, isMesh)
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
				isMesh := !*isChurn
				node.addPeer(conn, isMesh)
				go node.serveConn(conn)
			}
		}
	}

	go func() {
		waitDur := 16 * time.Second
		if *proofs >= 4 || *byzStall15 {
			waitDur = 18 * time.Second
		}
		time.Sleep(waitDur)
		hParts := make([]string, MaxPushHeight+1)
		for i := 0; i <= MaxPushHeight; i++ {
			hParts[i] = strconv.FormatUint(node.hRecv[i].Load(), 10)
		}
		hStr := strings.Join(hParts, ":")
		fmt.Printf(
			"STATS node=%d mode=%s dc=%v victim=%v churn=%v byz=%v mldsa_churn=%v egress_bytes=%d push_bytes=%d pull_bytes=%d flight_bytes=%d push_chunks=%d pull_chunks=%d skip_decoded=%d skip_maxfwd=%d skip_h_low=%d stalled_evicted=%d pull_sent=%d pull_served=%d sig_verifies=%d sig_dropped=%d sig_verify_us=%d h_recv=%s\n",
			node.ID, node.Mode, node.IsDC, node.IsVictim, node.IsHonestChurn, node.isByz(), node.IsMLDSAChurn,
			node.egressBytes.Load(), node.pushBytes.Load(), node.pullBytes.Load(), node.flightBytes.Load(),
			node.pushChunks.Load(), node.pullChunks.Load(), node.skipDecoded.Load(), node.skipMaxFwd.Load(),
			node.skipHLow.Load(), node.stalledEvicted.Load(), node.pullSent.Load(), node.pullServed.Load(),
			node.sigVerifies.Load(), node.sigDropped.Load(), node.sigVerifyUs.Load(), hStr,
		)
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
					hdr := make([]byte, 63)
					hdr[0] = MsgChunk
					binary.BigEndian.PutUint64(hdr[33:41], 1)
					binary.BigEndian.PutUint32(hdr[41:45], 1)
					binary.BigEndian.PutUint16(hdr[45:47], node.PrefixID)
					hdr[47] = 0
					hdr[48] = 1
					binary.BigEndian.PutUint32(hdr[57:61], uint32(node.ChunkSize))
					hdr[61] = 0
					hdr[62] = 1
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
				node.fwdLowOut[rootID] = node.TotalShards * node.myFanout()
				node.fwdHighOut[rootID] = node.TotalShards * node.myFanout()
				emitCount := node.TotalShards
				if *byzStall15 && pIdx == 0 {
					emitCount = 15
				}
				for j := 0; j < emitCount; j++ {
					node.chunks[rootID][uint8(j)] = shards[j]
					node.maxFwdH[rootID][uint8(j)] = MaxPushHeight
				}
				node.decoded[rootID] = true
				peersCopy := append([]quic.Connection(nil), node.peers...)
				node.mu.Unlock()

				fan := 8
				if fan > len(peersCopy) {
					fan = len(peersCopy)
				}
				for j := 0; j < emitCount; j++ {
					f := ChunkFrame{
						RootID:    rootID,
						Slot:      1,
						AggID:     aggID,
						PrefixID:  node.PrefixID,
						ChunkIdx:  uint8(j),
						Height:    MaxPushHeight,
						SendNs:    sendNs,
						SigValid:  1,
						HasHeader: 1,
						Payload:   shards[j],
					}
					for i := 0; i < fan; i++ {
						go node.sendChunk(peersCopy[(j+i)%len(peersCopy)], f, false)
					}
				}
			}
		}
		fmt.Printf("ORIGIN_SENT node=%d mode=%s proofs=%d\n", node.ID, *mode, *proofs)
	}

	select {}
}
