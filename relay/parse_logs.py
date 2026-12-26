import argparse
import csv
import glob
import re
import numpy as np


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--shadow-data", default="shadow.data")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    pat = re.compile(r"DECODED node=(\d+) slot=(\d+) latency_ms=([\d\.]+)")
    rows = []
    for path in glob.glob(f"{args.shadow_data}/hosts/node*/qcast-relay.*.stdout"):
        with open(path) as f:
            for line in f:
                m = pat.search(line)
                if m:
                    rows.append({
                        "node": int(m.group(1)),
                        "slot": int(m.group(2)),
                        "latency_ms": float(m.group(3)),
                    })

    if not rows:
        raise SystemExit("No DECODED lines found in Shadow output.")

    lats = np.array([r["latency_ms"] for r in rows])
    print(
        f"decoded_nodes={len(rows)} "
        f"p50={np.percentile(lats, 50):.2f}ms "
        f"p95={np.percentile(lats, 95):.2f}ms "
        f"p99={np.percentile(lats, 99):.2f}ms"
    )

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["node", "slot", "latency_ms"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
