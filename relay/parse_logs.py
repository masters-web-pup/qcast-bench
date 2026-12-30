import argparse
import csv
from pathlib import Path


def parse_kv(tokens: list[str]) -> dict[str, str]:
    out = {}
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--shadow-data", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    hosts_dir = Path(args.shadow_data) / "hosts"
    decoded_rows = []
    stats_rows = []

    for stdout_file in sorted(hosts_dir.glob("*/*.stdout")):
        text = stdout_file.read_text(errors="replace")
        for line in text.splitlines():
            parts = line.strip().split()
            if not parts:
                continue
            if parts[0] == "DECODED":
                kv = parse_kv(parts[1:])
                decoded_rows.append({
                    "node": int(kv.get("node", 0)),
                    "slot": int(kv.get("slot", 0)),
                    "agg": int(kv.get("agg", 0)),
                    "churn": kv.get("churn", "false") == "true",
                    "mldsa_churn": kv.get("mldsa_churn", "false") == "true",
                    "latency_ms": float(kv.get("latency_ms", 0.0)),
                })
            elif parts[0] == "STATS":
                kv = parse_kv(parts[1:])
                stats_rows.append({
                    "node": int(kv.get("node", 0)),
                    "mode": kv.get("mode", ""),
                    "dc": kv.get("dc", "false") == "true",
                    "victim": kv.get("victim", "false") == "true",
                    "churn": kv.get("churn", "false") == "true",
                    "byz": kv.get("byz", "false") == "true",
                    "mldsa_churn": kv.get("mldsa_churn", "false") == "true",
                    "egress_bytes": int(kv.get("egress_bytes", 0)),
                    "push_bytes": int(kv.get("push_bytes", 0)),
                    "pull_bytes": int(kv.get("pull_bytes", 0)),
                    "flight_bytes": int(kv.get("flight_bytes", 0)),
                    "push_chunks": int(kv.get("push_chunks", 0)),
                    "pull_chunks": int(kv.get("pull_chunks", 0)),
                    "skip_decoded": int(kv.get("skip_decoded", 0)),
                    "skip_maxfwd": int(kv.get("skip_maxfwd", 0)),
                    "skip_h_low": int(kv.get("skip_h_low", 0)),
                    "stalled_evicted": int(kv.get("stalled_evicted", 0)),
                    "pull_sent": int(kv.get("pull_sent", 0)),
                    "pull_served": int(kv.get("pull_served", 0)),
                    "sig_verifies": int(kv.get("sig_verifies", 0)),
                    "sig_dropped": int(kv.get("sig_dropped", 0)),
                    "sig_verify_us": int(kv.get("sig_verify_us", 0)),
                    "h_recv": kv.get("h_recv", ""),
                })

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["node", "slot", "agg", "churn", "mldsa_churn", "latency_ms"])
        w.writeheader()
        w.writerows(decoded_rows)

    stats_path = out_path.with_name(out_path.stem + "_stats.csv")
    stats_fields = [
        "node", "mode", "dc", "victim", "churn", "byz", "mldsa_churn",
        "egress_bytes", "push_bytes", "pull_bytes", "flight_bytes",
        "push_chunks", "pull_chunks", "skip_decoded", "skip_maxfwd",
        "skip_h_low", "stalled_evicted", "pull_sent", "pull_served",
        "sig_verifies", "sig_dropped", "sig_verify_us", "h_recv",
    ]
    with stats_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=stats_fields)
        w.writeheader()
        w.writerows(stats_rows)

    lats = sorted(r["latency_ms"] for r in decoded_rows if not r["churn"])
    p50 = lats[len(lats) // 2] if lats else 0.0
    p99 = lats[min(len(lats) - 1, int(0.99 * len(lats)))] if lats else 0.0
    honest_home = [r for r in stats_rows if not r["dc"] and not r["byz"] and not r["churn"]]
    all_home = [r for r in stats_rows if not r["dc"] and not r["churn"]]
    hh_mib = sum(r["egress_bytes"] for r in honest_home) / max(1, len(honest_home)) / (1024 * 1024)
    ah_mib = sum(r["egress_bytes"] for r in all_home) / max(1, len(all_home)) / (1024 * 1024)
    print(f"events={len(decoded_rows)} p50={p50:.1f}ms p99={p99:.1f}ms home_honest={hh_mib:.3f}MiB home_all={ah_mib:.3f}MiB")


if __name__ == "__main__":
    main()
