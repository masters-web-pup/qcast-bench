import argparse
import csv
import re
from pathlib import Path
import numpy as np

DEC_RE = re.compile(r"DECODED node=(\d+) slot=(\d+) agg=(\d+) churn=(true|false) latency_ms=([\d\.]+)")
STAT_RE = re.compile(
    r"STATS node=(\d+) mode=(\w+) dc=(true|false) victim=(true|false) churn=(true|false) "
    r"egress_bytes=(\d+) pull_sent=(\d+) pull_served=(\d+) "
    r"sig_verifies=(\d+) sig_dropped=(\d+) sig_verify_us=(\d+)"
)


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
                    "churn": m.group(4) == "true",
                    "latency_ms": float(m.group(5)),
                })
            ms = STAT_RE.search(line)
            if ms:
                stats_rows.append({
                    "node": int(ms.group(1)),
                    "mode": ms.group(2),
                    "dc": ms.group(3) == "true",
                    "victim": ms.group(4) == "true",
                    "churn": ms.group(5) == "true",
                    "egress_bytes": int(ms.group(6)),
                    "pull_sent": int(ms.group(7)),
                    "pull_served": int(ms.group(8)),
                    "sig_verifies": int(ms.group(9)),
                    "sig_dropped": int(ms.group(10)),
                    "sig_verify_us": int(ms.group(11)),
                })

    if not dec_rows:
        raise SystemExit("No DECODED lines found.")

    lats = np.array([r["latency_ms"] for r in dec_rows if not r["churn"]])
    churn_dec = len(set(r["node"] for r in dec_rows if r["churn"]))
    victims = [r for r in stats_rows if r["victim"]]
    v_ver = np.mean([r["sig_verifies"] for r in victims]) if victims else 0.0
    v_drop = np.mean([r["sig_dropped"] for r in victims]) if victims else 0.0
    v_cpu_pct = min(100.0, (np.mean([r["sig_verify_us"] for r in victims]) / 10_000_000.0) * 100.0) if victims else 0.0

    print(
        f"decoded_events={len(dec_rows)} churn_decoded={churn_dec} "
        f"p50={np.percentile(lats, 50):.2f}ms p95={np.percentile(lats, 95):.2f}ms p99={np.percentile(lats, 99):.2f}ms "
        f"victim_verifies={v_ver:.1f} victim_dropped={v_drop:.1f} victim_4core_cpu={v_cpu_pct:.2f}%"
    )

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["node", "slot", "agg", "churn", "latency_ms"])
        w.writeheader()
        w.writerows(dec_rows)

    if stats_rows:
        stats_out = args.out.replace(".csv", "_stats.csv")
        with open(stats_out, "w", newline="") as f:
            w = csv.DictWriter(
                f,
                fieldnames=[
                    "node", "mode", "dc", "victim", "churn", "egress_bytes",
                    "pull_sent", "pull_served", "sig_verifies", "sig_dropped", "sig_verify_us",
                ],
            )
            w.writeheader()
            w.writerows(stats_rows)


if __name__ == "__main__":
    main()
