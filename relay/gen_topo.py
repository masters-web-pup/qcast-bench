import argparse
import random
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nodes", type=int, default=100)
    parser.add_argument("--bin", required=True)
    parser.add_argument("--mode", default="qcast", choices=["qcast", "gossipsub", "seacast"])
    parser.add_argument("--home-bw", type=int, default=25)
    parser.add_argument("--proofs", type=int, default=1)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--byz-pct", type=float, default=0.0)
    parser.add_argument("--out", default="shadow.yaml")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    n = args.nodes
    dc_nodes = [0] + rng.sample(range(1, n), max(1, int(0.20 * n) - 1))
    dc_set = set(dc_nodes)
    bws = ["1 Gbit" if i in dc_set else f"{args.home_bw} Mbit" for i in range(n)]

    byz_count = int(round((n - 1) * args.byz_pct))
    byz_set = set(rng.sample(range(1, n), byz_count)) if byz_count > 0 else set()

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
        dc_choices = [d for d in dc_nodes if d != i]
        for d in rng.sample(dc_choices, min(2, len(dc_choices))):
            peers.add(d)
        while len(peers) < 8:
            p = rng.randrange(n)
            if p != i:
                peers.add(p)
        peer_str = ",".join(f"node{p}:5000" for p in sorted(peers))
        origin_flag = " -origin" if i == 0 else ""
        dc_flag = " -dc" if i in dc_set else ""
        byz_flag = " -byz-withhold" if i in byz_set else ""

        lines += [
            f"  node{i}:",
            "    network_node_id: 0",
            f'    bandwidth_down: "{bws[i]}"',
            f'    bandwidth_up: "{bws[i]}"',
            "    processes:",
            f"      - path: {Path(args.bin).resolve()}",
            f'        args: "-id {i} -listen 0.0.0.0:5000 -peers {peer_str} -mode {args.mode} -proofs {args.proofs}{origin_flag}{dc_flag}{byz_flag}"',
            "        start_time: 1s",
            "        expected_final_state: running",
            "        environment:",
            '          QUIC_GO_DISABLE_ECN: "1"',
            '          QUIC_GO_DISABLE_GSO: "1"',
        ]

    Path(args.out).write_text("\n".join(lines) + "\n")
    print(f"Generated {args.out} (mode={args.mode}, bw={args.home_bw}M, proofs={args.proofs}, seed={args.seed}, byz={len(byz_set)}/{n-1}).")


if __name__ == "__main__":
    main()
