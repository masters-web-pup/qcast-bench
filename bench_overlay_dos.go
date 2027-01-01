package main

import (
	"fmt"
	"time"

	"golang.org/x/crypto/sha3"
)

func benchLeanXMSSVerify(iters int) float64 {
	var msg [136]byte
	var out [32]byte
	for i := range msg {
		msg[i] = byte(i*31 + 7)
	}
	t0 := time.Now()
	for i := 0; i < iters; i++ {
		h := sha3.NewLegacyKeccak256()
		msg[0] = byte(i)
		for p := 0; p < 186; p++ {
			h.Write(msg[:])
		}
		h.Write(msg[:68])
		h.Sum(out[:0])
	}
	return float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0
}

func satMbps(cores int, msgBytes int, opUs float64) float64 {
	return float64(cores) * float64(msgBytes) * 8.0 / opUs
}

func main() {
	const iters = 10000
	xmssUs := benchLeanXMSSVerify(iters)
	fmt.Println("vector,msg_bytes,op_us,sat_1core_mbps,sat_2core_mbps,sat_4core_mbps")
	fmt.Printf("leanXMSS_min_header,3100,%.2f,%.2f,%.2f,%.2f\n",
		xmssUs, satMbps(1, 3100, xmssUs), satMbps(2, 3100, xmssUs), satMbps(4, 3100, xmssUs))
	fmt.Printf("leanXMSS_first_chunk,19676,%.2f,%.2f,%.2f,%.2f\n",
		xmssUs, satMbps(1, 19676, xmssUs), satMbps(2, 19676, xmssUs), satMbps(4, 19676, xmssUs))
	const starkUs = 6110.0
	fmt.Printf("leanVM_STARK_256KiB,262144,%.2f,%.2f,%.2f,%.2f\n",
		starkUs, satMbps(1, 262144, starkUs), satMbps(2, 262144, starkUs), satMbps(4, 262144, starkUs))
}
