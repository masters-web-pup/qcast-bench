import argparse
import csv
import os
import re
import subprocess
import time

OPENSSL = os.environ.get("OPENSSL_BIN", "/opt/openssl-3.5/bin/openssl")
LOSS_RATES = [0.0, 1.0, 2.0, 5.0]
TRIALS = 30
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cert-dir", default="/tmp/test_certs")
    args = parser.parse_args()

    gen_certs(args.cert_dir)
    rows = []
    pat = re.compile(r"ok=(\d+)\s+p50=([\d\.]+)\s+mean=([\d\.]+)\s+p95=([\d\.]+)")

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
                ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=90)
                m = pat.search(res.stdout)
                if not m:
                    print(f"[WARN] {name} loss={loss}% failed: {res.stderr.strip()}", flush=True)
                    continue
                ok, p50, mean, p95 = int(m.group(1)), float(m.group(2)), float(m.group(3)), float(m.group(4))
                print(f"{name} loss={loss}% ok={ok} p50={p50:.2f}ms p95={p95:.2f}ms", flush=True)
                rows.append({
                    "profile": name,
                    "alg": alg,
                    "loss_pct": loss,
                    "trials_ok": ok,
                    "p50_ms": p50,
                    "mean_ms": mean,
                    "p95_ms": p95,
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
    print(f"Wrote {len(rows)} real QUIC rows to {args.out}", flush=True)


if __name__ == "__main__":
    main()
