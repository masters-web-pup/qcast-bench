import argparse
import random
from pathlib import Path


def build_gml(xatu_rtt: bool) -> list[str]:
    if not xatu_rtt:
        return [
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
        ]

    edges = [
        (0, 0, "15 ms"), (1, 1, "15 ms"), (2, 2, "20 ms"), (3, 3, "20 ms"),
        (0, 1, "42500 us"), (0, 2, "80 ms"), (0, 3, "85 ms"),
        (1, 2, "80 ms"), (1, 3, "90 ms"), (2, 3, "55 ms"),
    ]
    gml = ["      graph [", "        directed 0"]
    for rid in range(4):
        gml += [
            "        node [",
            f"          id {rid}",
            '          host_bandwidth_down "10 Gbit"',
            '          host_bandwidth_up "10 Gbit"',
            "        ]",
        ]
    for s, t, lat in edges:
        gml += [
            "        edge [",
            f"          source {s}",
            f"          target {t}",
            f'          latency "{lat}"',
            "          packet_loss 0.0",
            "        ]",
        ]
    gml.append("      ]")
    return gml


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nodes", type=int, default=100)
    parser.add_argument("--bin", required=True)
    parser.add_argument("--mode", default="qcast", choices=["qcast", "gossipsub", "seacast"])
    parser.add_argument("--home-bw", type=int, default=25)
    parser.add_argument("--home-down-bw", type=int, default=0)
    parser.add_argument("--proofs", type=int, default=1)
    parser.add_argument("--stagger-batch", type=int, default=0)
    parser.add_argument("--stagger-ms", type=int, default=0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--byz-pct", type=float, default=0.0)
    parser.add_argument("--byz-hrace-pct", type=float, default=0.0)
    parser.add_argument("--byz-stall15", action="store_true")
    parser.add_argument("--sybil-nodes", type=int, default=0)
    parser.add_argument("--sybil-reconnect", action="store_true")
    parser.add_argument("--sybil-prefixes", type=int, default=1)
    parser.add_argument("--honest-churn", type=int, default=0)
    parser.add_argument("--no-dos-gate", action="store_true")
    parser.add_argument("--shared-cpu", action="store_true")
    parser.add_argument("--no-stop-on-decode", action="store_true")
    parser.add_argument("--seacast-fdc", type=int, default=6)
    parser.add_argument("--seacast-cancel", action="store_true")
    parser.add_argument("--churn-pct", type=float, default=0.0)
    parser.add_argument("--warm-pool", action="store_true")
    parser.add_argument("--mldsa-profile", default="mldsa44", choices=["none", "mldsa44", "mldsa65"])
    parser.add_argument("--xatu-rtt", action="store_true")
    parser.add_argument("--out", default="shadow.yaml")
    args = parser.parse_args()

    home_down = args.home_down_bw if args.home_down_bw > 0 else args.home_bw * 2
    rng = random.Random(args.seed)
    n = args.nodes
    dc_nodes = [0] + rng.sample(range(1, n), max(1, int(0.20 * n) - 1))
    dc_set = set(dc_nodes)
    home_nodes = [i for i in range(n) if i not in dc_set]
    bws_up = ["1 Gbit" if i in dc_set else f"{args.home_bw} Mbit" for i in range(n)]
    bws_down = ["1 Gbit" if i in dc_set else f"{home_down} Mbit" for i in range(n)]
    up_mbps_val = [1000 if i in dc_set else args.home_bw for i in range(n)]

    regions = {}
    for i in range(n):
        if not args.xatu_rtt:
            regions[i] = 0
        else:
            r = rng.random()
            if r < 0.40:
                regions[i] = 0
            elif r < 0.75:
                regions[i] = 1
            elif r < 0.93:
                regions[i] = 2
            else:
                regions[i] = 3

    byz_count = int(round((n - 1) * args.byz_pct))
    byz_set = set(rng.sample(range(1, n), byz_count)) if byz_count > 0 else set()
    rem_candidates = [i for i in range(1, n) if i not in byz_set]
    hrace_count = int(round((n - 1) * args.byz_hrace_pct))
    hrace_set = set(rng.sample(rem_candidates, min(hrace_count, len(rem_candidates)))) if hrace_count > 0 else set()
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

    stop_time = "25s" if args.proofs >= 4 or args.byz_stall15 else "23s"
    lines = [
        "general:",
        f"  stop_time: {stop_time}",
        "  model_unblocked_syscall_latency: true",
        "network:",
        "  graph:",
        "    type: gml",
        "    inline: |",
    ] + build_gml(args.xatu_rtt) + ["hosts:"]

    common_flags = ""
    if args.no_dos_gate:
        common_flags += " -no-dos-gate"
    if args.shared_cpu:
        common_flags += " -shared-cpu"
    if args.no_stop_on_decode:
        common_flags += " -stop-on-decode=false"
    if args.seacast_cancel:
        common_flags += " -seacast-cancel"
    if args.warm_pool:
        common_flags += " -warm-pool"
    if args.stagger_batch > 0:
        common_flags += f" -stagger-batch {args.stagger_batch} -stagger-ms {args.stagger_ms}"

    for i in range(n):
        peer_str = ",".join(f"node{p}:5000" for p in sorted(adj[i]))
        node_flags = ""
        if i == 0:
            node_flags += " -origin"
            if args.byz_stall15:
                node_flags += " -byz-stall15"
        if i in dc_set:
            node_flags += " -dc"
        if i in victim_dcs:
            node_flags += " -victim"
        if i in byz_set:
            node_flags += " -byz-withhold"
        if i in hrace_set:
            node_flags += " -byz-hrace"
        prefix_id = 100 + i

        lines += [
            f"  node{i}:",
            f"    network_node_id: {regions[i]}",
            f'    bandwidth_down: "{bws_down[i]}"',
            f'    bandwidth_up: "{bws_up[i]}"',
            "    processes:",
            f"      - path: {Path(args.bin).resolve()}",
            f'        args: "-id {i} -seed {args.seed} -listen 0.0.0.0:5000 -peers {peer_str} -mode {args.mode} -proofs {args.proofs} -prefix-id {prefix_id} -up-mbps {up_mbps_val[i]} -seacast-fdc {args.seacast_fdc} -churn-pct {args.churn_pct} -mldsa-profile {args.mldsa_profile}{common_flags}{node_flags}"',
            "        start_time: 1s",
            "        expected_final_state: running",
            "        environment:",
            '          QUIC_GO_DISABLE_ECN: "1"',
            '          QUIC_GO_DISABLE_GSO: "1"',
        ]

    victim_str = ",".join(f"node{v}:5000" for v in sorted(victim_dcs))
    for c_idx in range(args.honest_churn):
        cid = n + c_idx
        c_prefix = 500 + c_idx
        lines += [
            f"  churn{c_idx}:",
            "    network_node_id: 0",
            f'    bandwidth_down: "{home_down} Mbit"',
            f'    bandwidth_up: "{args.home_bw} Mbit"',
            "    processes:",
            f"      - path: {Path(args.bin).resolve()}",
            f'        args: "-id {cid} -seed {args.seed} -listen 0.0.0.0:5000 -peers {victim_str} -mode {args.mode} -prefix-id {c_prefix} -up-mbps {args.home_bw} -honest-churn{common_flags}"',
            "        start_time: 1s",
            "        expected_final_state: running",
            "        environment:",
            '          QUIC_GO_DISABLE_ECN: "1"',
            '          QUIC_GO_DISABLE_GSO: "1"',
        ]

    reconn_flag = " -sybil-reconnect" if args.sybil_reconnect else ""
    for s_idx in range(args.sybil_nodes):
        sid = n + args.honest_churn + s_idx
        s_prefix = 1 + (s_idx % max(1, args.sybil_prefixes))
        lines += [
            f"  sybil{s_idx}:",
            "    network_node_id: 0",
            '    bandwidth_down: "1 Gbit"',
            '    bandwidth_up: "1 Gbit"',
            "    processes:",
            f"      - path: {Path(args.bin).resolve()}",
            f'        args: "-id {sid} -seed {args.seed} -listen 0.0.0.0:5000 -peers {victim_str} -mode {args.mode} -prefix-id {s_prefix} -up-mbps 1000 -sybil-flood{reconn_flag}{common_flags}"',
            "        start_time: 1s",
            "        expected_final_state: running",
            "        environment:",
            '          QUIC_GO_DISABLE_ECN: "1"',
            '          QUIC_GO_DISABLE_GSO: "1"',
        ]

    Path(args.out).write_text("\n".join(lines) + "\n")
    print(f"Generated {args.out} (mode={args.mode}, home={home_down}/{args.home_bw}M, xatu={args.xatu_rtt}, proofs={args.proofs}, seed={args.seed}).")


if __name__ == "__main__":
    main()
