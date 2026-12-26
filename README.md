# qcast-bench

Transport and coded-relay benchmarks for post-quantum P2P gossip.

- `transport/`: OpenSSL 3.5 ML-KEM/ML-DSA handshake sweeps over Linux `netns` + `tc netem`.
- `relay/`: Go `quic-go` Reed-Solomon multi-tree relay and 100-node Shadow simulation scripts.
