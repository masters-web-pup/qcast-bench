import argparse
import random
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nodes", type=int, default=100)
    parser.add_argument("--bin", required=True)
    parser.add_argument("--mode", default="qcast", choices=["qcast", "gossipsub"])
    parser.add_argument("--home-bw", type=int, default=25)
    parser.add_argument("--proofs", type=int, default=1)
    parser.add_argument("--out", default="shadow.yaml")
    args = parser.parse_args()

    rng = random.Random(42)
    n = args.nodes
    bws = [f"{args.home_bw} Mbit" if rng.random() < 0.80 else "1 Gbit" for _ in range(n)]

    # Single-node GML graph with self-loop latency "50 ms" = 50 ms one-way (100 ms end-to-end RTT)
    lines = [
        "general:",
        "  stop_time: 22s",
        "  model_unblocked_syscall_latency: true",
        "network:",
        "  graph:",
        "    type: gml",
        "    inline: |",
        "      graph [",
        "        directed 0",
        "        node [",
        "          id 0",
        '          host_bandwidth_down "1 Gbit"',
        '          host_bandwidth_up "1 Gbit"',
        "        ]",
        "        edge [",
        "          source 0",
        "          target 0",
        '          latency "50 ms"',
        "          packet_loss 0.0",
        "        ]",
        "      ]",
        "hosts:",
    ]

    for i in range(n):
        peers = set()
        while len(peers) < 8:
            p = rng.randrange(n)
            if p != i:
                peers.add(p)
        peer_str = ",".join(f"node{p}:5000" for p in sorted(peers))
        origin_flag = " -origin" if i == 0 else ""

        lines += [
            f"  node{i}:",
            "    network_node_id: 0",
            f'    bandwidth_down: "{bws[i]}"',
            f'    bandwidth_up: "{bws[i]}"',
            "    processes:",
            f"      - path: {Path(args.bin).resolve()}",
            f'        args: "-id {i} -listen 0.0.0.0:5000 -peers {peer_str} -mode {args.mode} -proofs {args.proofs}{origin_flag}"',
            "        start_time: 1s",
            "        expected_final_state: running",
            "        environment:",
            '          QUIC_GO_DISABLE_ECN: "1"',
            '          QUIC_GO_DISABLE_GSO: "1"',
        ]

    Path(args.out).write_text("\n".join(lines) + "\n")
    print(f"Generated {args.out} ({args.mode}, {args.home_bw} Mbps, {args.proofs} proofs, {n} nodes).")


if __name__ == "__main__":
    main()
