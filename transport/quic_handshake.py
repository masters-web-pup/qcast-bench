import argparse
import csv
import os
import subprocess
import time
import numpy as np

OPENSSL = os.environ.get("OPENSSL_BIN", "/opt/openssl-3.5/bin/openssl")
LOSS_RATES = [0.0, 1.0, 2.0, 5.0]
TRIALS = 300
PORT = 4433

PROFILES = [
    ("Ed25519_Cold",       "ed25519", 0),
    ("ML-DSA-44_Cold",     "mldsa44", 0),
    ("ML-DSA-44_NewToken", "mldsa44", 1),
    ("ML-DSA-65_Cold",     "mldsa65", 0),
    ("ML-DSA-65_NewToken", "mldsa65", 1),
]


def set_netem(loss_pct: float, one_way_ms: int = 50):
    for ns, dev in [("ns_srv", "veth_srv"), ("ns_cli", "veth_cli")]:
        cmd = [
            "ip", "netns", "exec", ns, "tc", "qdisc", "replace",
            "dev", dev, "root", "netem", "delay", f"{one_way_ms}ms"
        ]
        if loss_pct > 0:
            cmd += ["loss", f"{loss_pct}%"]
        subprocess.run(cmd, check=True)


def gen_certs(cert_dir: str):
    os.makedirs(cert_dir, exist_ok=True)
    for alg in ("ed25519", "mldsa44", "mldsa65"):
        key = os.path.join(cert_dir, f"{alg}.key")
        crt = os.path.join(cert_dir, f"{alg}.crt")
        subprocess.run([
            OPENSSL, "req", "-x509", "-newkey", alg,
            "-keyout", key, "-out", crt,
            "-days", "1", "-nodes", "-subj", f"/CN=node-{alg}"
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def bootstrap_ci(arr: np.ndarray, q: float, n_boot: int = 1000) -> tuple[float, float]:
    rng = np.random.default_rng(42)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    stats = np.percentile(arr[idx], q, axis=1)
    return float(np.percentile(stats, 2.5)), float(np.percentile(stats, 97.5))


def capture_pcap_trace(server_bin: str, client_bin: str, crt: str, key: str, out_txt: str):
    set_netem(0.0, 50)
    srv = subprocess.Popen([
        "ip", "netns", "exec", "ns_srv", server_bin, str(PORT), crt, key
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    tcpdump = subprocess.Popen([
        "ip", "netns", "exec", "ns_cli", "tcpdump", "-i", "veth_cli",
        "-nn", "-tt", "udp", "port", str(PORT)
    ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(0.2)
    subprocess.run([
        "ip", "netns", "exec", "ns_cli", client_bin, "10.0.0.1", str(PORT), "1", "0"
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    time.sleep(0.2)
    tcpdump.terminate()
    out, _ = tcpdump.communicate(timeout=5)
    srv.terminate()
    srv.wait()
    with open(out_txt, "w") as f:
        f.write(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cert-dir", default="/tmp/test_certs")
    args = parser.parse_args()

    gen_certs(args.cert_dir)
    out_dir = os.path.dirname(args.out) or "."

    # Capture 0%-loss packet traces to diagnose OpenSSL 3.5.0 flight sizes
    for alg in ("ed25519", "mldsa65"):
        capture_pcap_trace(
            args.server, args.client,
            os.path.join(args.cert_dir, f"{alg}.crt"),
            os.path.join(args.cert_dir, f"{alg}.key"),
            os.path.join(out_dir, f"pcap_0loss_{alg}.txt"),
        )

    rows = []
    for name, alg, resume in PROFILES:
        key = os.path.join(args.cert_dir, f"{alg}.key")
        crt = os.path.join(args.cert_dir, f"{alg}.crt")

        srv = subprocess.Popen([
            "ip", "netns", "exec", "ns_srv",
            args.server, str(PORT), crt, key
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.3)

        try:
            for loss in LOSS_RATES:
                set_netem(loss, 50)
                res = subprocess.run([
                    "ip", "netns", "exec", "ns_cli",
                    args.client, "10.0.0.1", str(PORT), str(TRIALS), str(resume)
                ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=600)
                samples = [
                    float(line.split()[1])
                    for line in res.stdout.splitlines()
                    if line.startswith("SAMPLE ")
                ]
                if not samples:
                    print(f"[WARN] {name} loss={loss}% failed: {res.stderr.strip()}", flush=True)
                    continue
                arr = np.array(samples)
                p50 = float(np.percentile(arr, 50))
                p95 = float(np.percentile(arr, 95))
                p50_lo, p50_hi = bootstrap_ci(arr, 50)
                p95_lo, p95_hi = bootstrap_ci(arr, 95)
                print(
                    f"{name} loss={loss}% n={len(arr)} "
                    f"p50={p50:.2f}[{p50_lo:.2f},{p50_hi:.2f}] "
                    f"p95={p95:.2f}[{p95_lo:.2f},{p95_hi:.2f}]",
                    flush=True
                )
                rows.append({
                    "profile": name,
                    "alg": alg,
                    "loss_pct": loss,
                    "trials_ok": len(arr),
                    "p50_ms": round(p50, 2),
                    "p50_ci_lo": round(p50_lo, 2),
                    "p50_ci_hi": round(p50_hi, 2),
                    "mean_ms": round(float(np.mean(arr)), 2),
                    "p95_ms": round(p95, 2),
                    "p95_ci_lo": round(p95_lo, 2),
                    "p95_ci_hi": round(p95_hi, 2),
                })
        finally:
            srv.terminate()
            srv.wait()

    if not rows:
        raise SystemExit("No QUIC handshake rows collected.")

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} rows (n={TRIALS}) to {args.out}", flush=True)


if __name__ == "__main__":
    main()
