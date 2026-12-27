import argparse
import csv
import re
from pathlib import Path
import numpy as np

DEC_RE = re.compile(r"DECODED node=(\d+) slot=(\d+) agg=(\d+) latency_ms=([\d\.]+)")
STAT_RE = re.compile(r"STATS node=(\d+) mode=(\w+) dc=(true|false) egress_bytes=(\d+) pull_sent=(\d+) pull_served=(\d+)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--shadow-data", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    dec_rows = []
    stats_rows = []
    for p in Path(args.shadow_data).rglob("*.stdout"):
        for line in p.read_text(errors="ignore").splitlines():
            m = DEC_RE.search(line)
            if m:
                dec_rows.append({
                    "node": int(m.group(1)),
                    "slot": int(m.group(2)),
                    "agg": int(m.group(3)),
                    "latency_ms": float(m.group(4)),
                })
            ms = STAT_RE.search(line)
            if ms:
                stats_rows.append({
                    "node": int(ms.group(1)),
                    "mode": ms.group(2),
                    "dc": ms.group(3) == "true",
                    "egress_bytes": int(ms.group(4)),
                    "pull_sent": int(ms.group(5)),
                    "pull_served": int(ms.group(6)),
                })

    if not dec_rows:
        raise SystemExit("No DECODED lines found.")

    lats = np.array([r["latency_ms"] for r in dec_rows])
    home_eg = np.array([r["egress_bytes"] / (1024 * 1024) for r in stats_rows if not r["dc"]]) if stats_rows else np.array([0.0])
    dc_eg = np.array([r["egress_bytes"] / (1024 * 1024) for r in stats_rows if r["dc"]]) if stats_rows else np.array([0.0])
    pulls_sent = sum(r["pull_sent"] for r in stats_rows)
    pulls_served = sum(r["pull_served"] for r in stats_rows)

    print(
        f"decoded_events={len(dec_rows)} unique_nodes={len(set(r['node'] for r in dec_rows))} "
        f"p50={np.percentile(lats, 50):.2f}ms p95={np.percentile(lats, 95):.2f}ms p99={np.percentile(lats, 99):.2f}ms "
        f"home_egress={np.mean(home_eg):.3f}MiB dc_egress={np.mean(dc_eg):.3f}MiB "
        f"pull_sent={pulls_sent} pull_served={pulls_served}"
    )

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["node", "slot", "agg", "latency_ms"])
        w.writeheader()
        w.writerows(dec_rows)

    if stats_rows:
        stats_out = args.out.replace(".csv", "_stats.csv")
        with open(stats_out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["node", "mode", "dc", "egress_bytes", "pull_sent", "pull_served"])
            w.writeheader()
            w.writerows(stats_rows)


if __name__ == "__main__":
    main()
