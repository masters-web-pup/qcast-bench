import csv
import os
import subprocess
import time
import numpy as np
from concurrent.futures import ThreadPoolExecutor

PROFILES = [
    ("Ed25519 Cold",             "ed25519", 4433, 0, 0),
    ("ML-DSA-44 Cold",           "mldsa44", 4434, 0, 0),
    ("ML-DSA-44 Resumed",        "mldsa44", 4435, 1, 0),
    ("ML-DSA-65 Cold",           "mldsa65", 4436, 0, 0),
    ("ML-DSA-65 Resumed",        "mldsa65", 4437, 1, 0),
    ("ML-DSA-44 NoVal Resumed",  "mldsa44", 4438, 1, 1),
    ("ML-DSA-65 NoVal Resumed",  "mldsa65", 4439, 1, 1),
]

LOSS_LEVELS = [0, 1, 2, 5]
N_TRIALS = 1000


def bootstrap_p95_ci(arr, n_boot=2000, seed=42):
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    boots = np.percentile(arr[idx], 95, axis=1)
    return float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))


def run_profile(name, alg, port, resume, no_val, loss, n_trials):
    srv_cmd = [
        "ip", "netns", "exec", "ns_srv", "./quic_server",
        str(port), f"/tmp/p3_certs/{alg}.crt", f"/tmp/p3_certs/{alg}.key", str(no_val)
    ]
    srv = subprocess.Popen(srv_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.25)
    try:
        cli_cmd = [
            "ip", "netns", "exec", "ns_cli", "./quic_client",
            "10.0.0.1", str(port), str(n_trials), str(resume)
        ]
        out = subprocess.check_output(cli_cmd, text=True, stderr=subprocess.DEVNULL)
        samples = [float(line.split()[1]) for line in out.splitlines() if line.startswith("SAMPLE ")]
        arr = np.array(samples, dtype=float)
        p50 = float(np.percentile(arr, 50))
        mean = float(np.mean(arr))
        p95 = float(np.percentile(arr, 95))
        lo, hi = bootstrap_p95_ci(arr)
        return {
            "profile": name,
            "loss_pct": loss,
            "n": len(arr),
            "p50_ms": round(p50, 2),
            "mean_ms": round(mean, 2),
            "p95_ms": round(p95, 2),
            "ci_lo": round(lo, 2),
            "ci_hi": round(hi, 2),
        }
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=2)
        except subprocess.TimeoutExpired:
            srv.kill()


def main():
    os.makedirs("results", exist_ok=True)
    os.makedirs("/tmp/p3_certs", exist_ok=True)
    for alg in ["ed25519", "mldsa44", "mldsa65"]:
        subprocess.run([
            "/opt/openssl-3.5/bin/openssl", "req", "-x509", "-newkey", alg,
            "-keyout", f"/tmp/p3_certs/{alg}.key",
            "-out", f"/tmp/p3_certs/{alg}.crt",
            "-days", "1", "-nodes", "-subj", f"/CN=node-{alg}"
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    rows = []
    for loss in LOSS_LEVELS:
        netem_args = ["delay", "50ms"] if loss == 0 else ["delay", "50ms", "loss", f"{loss}%"]
        subprocess.run(["ip", "netns", "exec", "ns_srv", "tc", "qdisc", "replace", "dev", "veth_srv", "root", "netem"] + netem_args, check=True)
        subprocess.run(["ip", "netns", "exec", "ns_cli", "tc", "qdisc", "replace", "dev", "veth_cli", "root", "netem"] + netem_args, check=True)

        # Run all 7 profiles concurrently on distinct UDP ports
        with ThreadPoolExecutor(max_workers=len(PROFILES)) as ex:
            futs = [
                ex.submit(run_profile, name, alg, port, res, nv, loss, N_TRIALS)
                for (name, alg, port, res, nv) in PROFILES
            ]
            for f in futs:
                r = f.result()
                rows.append(r)
                print(
                    f"[loss={loss}%] {r['profile']:<24} n={r['n']} "
                    f"p50={r['p50_ms']:.1f} mean={r['mean_ms']:.1f} "
                    f"p95={r['p95_ms']:.1f} [{r['ci_lo']:.1f}, {r['ci_hi']:.1f}]",
                    flush=True
                )

    with open("results/openssl_n1000_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["profile", "loss_pct", "n", "p50_ms", "mean_ms", "p95_ms", "ci_lo", "ci_hi"])
        w.writeheader()
        w.writerows(rows)
    print("Saved results/openssl_n1000_summary.csv")


if __name__ == "__main__":
    main()
