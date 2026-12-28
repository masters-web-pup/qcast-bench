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
    parser.add_argument("--stagger-batch", type=int, default=0)
    parser.add_argument("--stagger-ms", type=int, default=0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--byz-pct", type=float, default=0.0)
    parser.add_argument("--sybil-nodes", type=int, default=0)
    parser.add_argument("--no-dos-gate", action="store_true")
    parser.add_argument("--out", default="shadow.yaml")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    n = args.nodes
    dc_nodes = [0] + rng.sample(range(1, n), max(1, int(0.20 * n) - 1))
    dc_set = set(dc_nodes)
    home_nodes = [i for i in range(n) if i not in dc_set]
    bws = ["1 Gbit" if i in dc_set else f"{args.home_bw} Mbit" for i in range(n)]

    byz_count = int(round((n - 1) * args.byz_pct))
    byz_set = set(rng.sample(range(1, n), byz_count)) if byz_count > 0 else set()
    victim_dcs = set(dc_nodes[1:3]) if args.sybil_nodes > 0 else set()

    adj = {i: set() for i in range(n)}
    for d in dc_nodes:
        others = [x for x in dc_nodes if x != d]
        for target in rng.sample(others, min(8, len(others))):
            adj[d].add(target)

    for h in rng.sample(home_nodes, min(8, len(home_nodes))):
        adj[0].add(h)

    for h in home_nodes:
        for d in rng.sample(dc_nodes, min(2, len(dc_nodes))):
            adj[h].add(d)
        h_others = [x for x in home_nodes if x != h]
        for peer in rng.sample(h_others, min(6, len(h_others))):
            adj[h].add(peer)

    lines = [
        "general:",
        "  stop_time: 23s",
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

    no_dos_flag = " -no-dos-gate" if args.no_dos_gate else ""
    stagger_flags = f" -stagger-batch {args.stagger_batch} -stagger-ms {args.stagger_ms}" if args.stagger_batch > 0 else ""

    for i in range(n):
        peer_str = ",".join(f"node{p}:5000" for p in sorted(adj[i]))
        origin_flag = " -origin" if i == 0 else ""
        dc_flag = " -dc" if i in dc_set else ""
        victim_flag = " -victim" if i in victim_dcs else ""
        byz_flag = " -byz-withhold" if i in byz_set else ""

        lines += [
            f"  node{i}:",
            "    network_node_id: 0",
            f'    bandwidth_down: "{bws[i]}"',
            f'    bandwidth_up: "{bws[i]}"',
            "    processes:",
            f"      - path: {Path(args.bin).resolve()}",
            f'        args: "-id {i} -listen 0.0.0.0:5000 -peers {peer_str} -mode {args.mode} -proofs {args.proofs}{stagger_flags}{origin_flag}{dc_flag}{victim_flag}{byz_flag}{no_dos_flag}"',
            "        start_time: 1s",
            "        expected_final_state: running",
            "        environment:",
            '          QUIC_GO_DISABLE_ECN: "1"',
            '          QUIC_GO_DISABLE_GSO: "1"',
        ]

    victim_str = ",".join(f"node{v}:5000" for v in sorted(victim_dcs))
    for s_idx in range(args.sybil_nodes):
        sid = n + s_idx
        lines += [
            f"  sybil{s_idx}:",
            "    network_node_id: 0",
            '    bandwidth_down: "1 Gbit"',
            '    bandwidth_up: "1 Gbit"',
            "    processes:",
            f"      - path: {Path(args.bin).resolve()}",
            f'        args: "-id {sid} -listen 0.0.0.0:5000 -peers {victim_str} -mode {args.mode} -sybil-flood"',
            "        start_time: 1s",
            "        expected_final_state: running",
            "        environment:",
            '          QUIC_GO_DISABLE_ECN: "1"',
            '          QUIC_GO_DISABLE_GSO: "1"',
        ]

    Path(args.out).write_text("\n".join(lines) + "\n")
    print(f"Generated {args.out} (mode={args.mode}, bw={args.home_bw}M, proofs={args.proofs}, stagger={args.stagger_batch}@{args.stagger_ms}ms, seed={args.seed}).")


if __name__ == "__main__":
    main()
