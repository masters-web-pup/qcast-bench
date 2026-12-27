import argparse
import csv
import os
import signal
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


def capture_pcap_trace(server_bin: str, client_bin: str, crt: str, key: str, out_txt: str):
    set_netem(0.0, 50)
    srv = subprocess.Popen([
        "ip", "netns", "exec", "ns_srv", server_bin, str(PORT), crt, key
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)

    # -l forces line-buffered stdout; SIGINT flushes cleanly
    tcpdump = subprocess.Popen([
        "ip", "netns", "exec", "ns_cli", "tcpdump", "-l", "-i", "veth_cli",
        "-nn", "-tt", "udp", "port", str(PORT)
    ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(0.3)

    subprocess.run([
        "ip", "netns", "exec", "ns_cli", client_bin, "10.0.0.1", str(PORT), "1", "0"
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    time.sleep(0.4)

    tcpdump.send_signal(signal.SIGINT)
    out, _ = tcpdump.communicate(timeout=5)
    srv.terminate()
    srv.wait()
    with open(out_txt, "w") as f:
        f.write(out)
    print(f"Captured {len(out.splitlines())} UDP packets -> {out_txt}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cert-dir", default="/tmp/test_certs")
    parser.add_argument("--pcap-only", action="store_true")
    args = parser.parse_args()

    gen_certs(args.cert_dir)
    out_dir = os.path.dirname(args.out) or "."

    for alg in ("ed25519", "mldsa44", "mldsa65"):
        capture_pcap_trace(
            args.server, args.client,
            os.path.join(args.cert_dir, f"{alg}.crt"),
            os.path.join(args.cert_dir, f"{alg}.key"),
            os.path.join(out_dir, f"pcap_0loss_{alg}.txt"),
        )

    if args.pcap_only:
        print("PCAP-only diagnostic complete.", flush=True)
        return


if __name__ == "__main__":
    main()
