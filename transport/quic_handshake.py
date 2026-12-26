import argparse
import csv
import os
import subprocess
import time

OPENSSL = os.environ.get("OPENSSL_BIN", "/opt/openssl-3.5/bin/openssl")
LOSS_RATES = [0.0, 1.0, 2.0, 5.0]
TRIALS = 20
PORT = 4433

PROFILES = [
    ("Ed25519_Cold",       "ed25519", False),
    ("ML-DSA-44_Cold",     "mldsa44", False),
    ("ML-DSA-44_NewToken", "mldsa44", True),
    ("ML-DSA-65_Cold",     "mldsa65", False),
    ("ML-DSA-65_NewToken", "mldsa65", True),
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


def run_quic_handshake(ticket_file: str | None) -> float:
    cmd = [
        "ip", "netns", "exec", "ns_cli",
        OPENSSL, "s_client", "-quic", "-connect", f"10.0.0.1:{PORT}",
        "-groups", "X25519MLKEM768", "-alpn", "qcast", "-ign_eof"
    ]
    saving_ticket = bool(ticket_file and not os.path.exists(ticket_file))
    if ticket_file and os.path.exists(ticket_file):
        cmd += ["-sess_in", ticket_file]
    elif saving_ticket:
        cmd += ["-sess_out", ticket_file]

    t0 = time.perf_counter()
    res = subprocess.run(
        cmd, input=b"HI\n",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=3
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"s_client -quic failed ({res.returncode}): {err}")
    return elapsed_ms


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cert-dir", default="/tmp/test_certs")
    args = parser.parse_args()

    gen_certs(args.cert_dir)
    rows = []

    for name, alg, use_ticket in PROFILES:
        key = os.path.join(args.cert_dir, f"{alg}.key")
        crt = os.path.join(args.cert_dir, f"{alg}.crt")
        ticket = os.path.join(args.cert_dir, f"{alg}.sess") if use_ticket else None
        if ticket and os.path.exists(ticket):
            os.remove(ticket)

        srv = subprocess.Popen([
            "ip", "netns", "exec", "ns_srv",
            args.server, str(PORT), crt, key
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.4)

        try:
            if use_ticket:
                set_netem(0.0, 50)
                try:
                    run_quic_handshake(ticket)
                except (subprocess.SubprocessError, RuntimeError) as e:
                    print(f"[WARN] Ticket prime failed for {name}: {e}", flush=True)
                    continue

            for loss in LOSS_RATES:
                set_netem(loss, 50)
                samples = []
                consec_fails = 0
                for _ in range(TRIALS):
                    try:
                        samples.append(run_quic_handshake(ticket))
                        consec_fails = 0
                    except (subprocess.SubprocessError, RuntimeError) as e:
                        consec_fails += 1
                        if consec_fails >= 3:
                            print(f"[WARN] Aborting {name} @ {loss}% loss after 3 consecutive fails: {e}", flush=True)
                            break
                samples.sort()
                if not samples:
                    continue
                p50 = samples[len(samples) // 2]
                p95 = samples[int(len(samples) * 0.95)]
                mean = sum(samples) / len(samples)
                print(f"{name} loss={loss}% ok={len(samples)} p50={p50:.2f}ms p95={p95:.2f}ms", flush=True)
                rows.append({
                    "profile": name,
                    "alg": alg,
                    "loss_pct": loss,
                    "trials_ok": len(samples),
                    "p50_ms": round(p50, 2),
                    "mean_ms": round(mean, 2),
                    "p95_ms": round(p95, 2),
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
