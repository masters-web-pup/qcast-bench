package main

import (
	"crypto/rand"
	"fmt"
	"log"
	"sort"
	"time"

	"github.com/klauspost/reedsolomon"
	"golang.org/x/crypto/sha3"
)

const (
	benchData   = 16
	benchParity = 4
	benchTotal  = benchData + benchParity
	benchIters  = 1000
)

func keccak256(data []byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildBinaryMerkleRoot(leaves [][32]byte) [32]byte {
	level := make([][32]byte, len(leaves))
	copy(level, leaves)
	var buf [64]byte
	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, nextLen)
		for i := 0; i < len(level); i += 2 {
			copy(buf[0:32], level[i][:])
			if i+1 < len(level) {
				copy(buf[32:64], level[i+1][:])
			} else {
				copy(buf[32:64], level[i][:])
			}
			next[i/2] = keccak256(buf[:])
		}
		level = next
	}
	return level[0]
}

func fullMerkleRoot(shards [][]byte) [32]byte {
	leaves := make([][32]byte, len(shards))
	for i, s := range shards {
		leaves[i] = keccak256(s)
	}
	return buildBinaryMerkleRoot(leaves)
}

func cachedMerkleRoot(shards [][]byte, cached [][32]byte) [32]byte {
	leaves := make([][32]byte, len(shards))
	copy(leaves, cached)
	// Re-hash only the 4 reconstructed parity shards (indices 16..19)
	for i := benchData; i < benchTotal; i++ {
		leaves[i] = keccak256(shards[i])
	}
	return buildBinaryMerkleRoot(leaves)
}

func summarize(name string, vals []float64) {
	sort.Float64s(vals)
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	p50 := vals[len(vals)/2]
	p95 := vals[int(float64(len(vals))*0.95)]
	fmt.Printf("%-28s mean=%.2f us  p50=%.2f us  p95=%.2f us\n", name, mean, p50, p95)
}

func main() {
	enc, err := reedsolomon.New(benchData, benchParity)
	if err != nil {
		log.Fatal(err)
	}

	proof := make([]byte, 256*1024)
	_, _ = rand.Read(proof)
	origShards, _ := enc.Split(proof)
	_ = enc.Encode(origShards)

	cachedLeaves := make([][32]byte, benchTotal)
	for i := 0; i < benchData; i++ {
		cachedLeaves[i] = keccak256(origShards[i])
	}

	tDecode := make([]float64, benchIters)
	tEncode := make([]float64, benchIters)
	tFullMerkle := make([]float64, benchIters)
	tCachedMerkle := make([]float64, benchIters)
	tTotalFull := make([]float64, benchIters)
	tTotalCached := make([]float64, benchIters)

	for i := 0; i < benchIters; i++ {
		work := make([][]byte, benchTotal)
		for j := 0; j < benchData; j++ {
			work[j] = make([]byte, len(origShards[j]))
			copy(work[j], origShards[j])
		}
		// Simulate worst-case 4 lost shards (0..3)
		for j := 0; j < benchParity; j++ {
			work[j] = nil
			work[benchData+j] = make([]byte, len(origShards[benchData+j]))
			copy(work[benchData+j], origShards[benchData+j])
		}

		t0 := time.Now()
		_ = enc.Reconstruct(work)
		dDec := float64(time.Since(t0).Nanoseconds()) / 1e3

		t1 := time.Now()
		_ = enc.Encode(work)
		dEnc := float64(time.Since(t1).Nanoseconds()) / 1e3

		t2 := time.Now()
		_ = fullMerkleRoot(work)
		dFull := float64(time.Since(t2).Nanoseconds()) / 1e3

		t3 := time.Now()
		_ = cachedMerkleRoot(work, cachedLeaves)
		dCached := float64(time.Since(t3).Nanoseconds()) / 1e3

		tDecode[i] = dDec
		tEncode[i] = dEnc
		tFullMerkle[i] = dFull
		tCachedMerkle[i] = dCached
		tTotalFull[i] = dDec + dEnc + dFull
		tTotalCached[i] = dDec + dEnc + dCached
	}

	fmt.Printf("Direct Go RS(20,16) + Binary Keccak-256 Merkle Benchmark (n=%d)\n", benchIters)
	summarize("RS(20,16) Reconstruct (4)", tDecode)
	summarize("RS(20,16) Re-Encode", tEncode)
	summarize("Merkle Full (20 leaves+19)", tFullMerkle)
	summarize("Merkle Cached (4 leaves+19)", tCachedMerkle)
	summarize("Total T_dec (Full)", tTotalFull)
	summarize("Total T_dec (Cached)", tTotalCached)
}
