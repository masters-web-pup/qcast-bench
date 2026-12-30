import argparse
import concurrent.futures
import csv
import json
import random
import subprocess
from pathlib import Path

import numpy as np


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, text=True, capture_output=True)


def setup_namespaces(num_slots: int):
    for k in range(num_slots):
        ns_s = f"ns_srv_{k}"
        ns_c = f"ns_cli_{k}"
        vs = f"veth_s_{k}"
        vc = f"veth_c_{k}"
        ip_s = f"10.201.{k}.1"
        ip_c = f"10.201.{k}.2"
        run_cmd(f"ip netns del {ns_s} 2>/dev/null || true", check=False)
        run_cmd(f"ip netns del {ns_c} 2>/dev/null || true", check=False)
        run_cmd(f"ip netns add {ns_s}")
        run_cmd(f"ip netns add {ns_c}")
        run_cmd(f"ip link add {vs} type veth peer name {vc}")
        run_cmd(f"ip link set {vs} netns {ns_s}")
        run_cmd(f"ip link set {vc} netns {ns_c}")
        run_cmd(f"ip netns exec {ns_s} ip link set lo up")
        run_cmd(f"ip netns exec {ns_c} ip link set lo up")
        run_cmd(f"ip netns exec {ns_s} ip addr add {ip_s}/24 dev {vs}")
        run_cmd(f"ip netns exec {ns_c} ip addr add {ip_c}/24 dev {vc}")
        run_cmd(f"ip netns exec {ns_s} ip link set {vs} up")
        run_cmd(f"ip netns exec {ns_c} ip link set {vc} up")
        run_cmd(f"ip netns exec {ns_s} tc qdisc add dev {vs} root netem delay 50ms loss 0%")
        run_cmd(f"ip netns exec {ns_c} tc qdisc add dev {vc} root netem delay 50ms loss 0%")


def teardown_namespaces(num_slots: int):
    for k in range(num_slots):
        run_cmd(f"ip netns del ns_srv_{k} 2>/dev/null || true", check=False)
        run_cmd(f"ip netns del ns_cli_{k} 2>/dev/null || true", check=False)


def run_block(slot: int, bin_path: str, lib_path: str, cert_dir: Path, task: dict):
    profile = task["profile"]
    loss = task["loss"]
    trials = task["trials"]
    block = task["block"]
    ip_s = f"10.201.{slot}.1"
    ns_s = f"ns_srv_{slot}"
    ns_c = f"ns_cli_{slot}"
    vs = f"veth_s_{slot}"
    vc = f"veth_c_{slot}"

    run_cmd(f"ip netns exec {ns_s} tc qdisc change dev {vs} root netem delay 50ms loss {loss}%")
    run_cmd(f"ip netns exec {ns_c} tc qdisc change dev {vc} root netem delay 50ms loss {loss}%")

    cert_map = {
        "ed25519": ("ed25519_cert.pem", "ed25519_key.pem", 0, 0),
        "mldsa44_cold": ("mldsa44_cert.pem", "mldsa44_key.pem", 0, 0),
        "mldsa44_res": ("mldsa44_cert.pem", "mldsa44_key.pem", 0, 1),
        "mldsa65_cold": ("mldsa65_cert.pem", "mldsa65_key.pem", 0, 0),
        "mldsa65_res": ("mldsa65_cert.pem", "mldsa65_key.pem", 0, 1),
        "mldsa44_noval_res": ("mldsa44_cert.pem", "mldsa44_key.pem", 1, 1),
        "mldsa65_noval_res": ("mldsa65_cert.pem", "mldsa65_key.pem", 1, 1),
    }
    cert_f, key_f, noval, resumed = cert_map[profile]
    env_str = f"LD_LIBRARY_PATH={lib_path}"
    best_rows = []
    last_err = ""

    for attempt in range(3):
        port = 44000 + slot * 200 + (block * 3 + attempt) % 200
        srv_cmd = [
            "ip", "netns", "exec", ns_s, "env", env_str,
            bin_path, "server", ip_s, str(port),
            str(cert_dir / cert_f), str(cert_dir / key_f),
            str(noval), str(resumed),
        ]
        cli_cmd = [
            "ip", "netns", "exec", ns_c, "env", env_str,
            bin_path, "client", ip_s, str(port),
            str(cert_dir / cert_f),
            str(trials), str(resumed),
        ]

        srv = subprocess.Popen(srv_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = srv.stdout.readline().strip()
            if ready != "READY":
                srv.terminate()
                _, serr = srv.communicate(timeout=5)
                last_err = f"srv not ready (got={ready!r}, rc={srv.returncode}, err={serr.strip()})"
                continue
            cli = subprocess.run(cli_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            srv.kill()
            _, serr = srv.communicate(timeout=5)
            last_err = f"cli timeout (srv_err={serr.strip()})"
            continue

        srv.terminate()
        try:
            _, serr = srv.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
            _, serr = srv.communicate(timeout=5)

        rows = []
        for line in cli.stdout.splitlines():
            if line.startswith("TRIAL,"):
                parts = line.split(",")
                rows.append({
                    "profile": profile,
                    "loss_pct": loss,
                    "block": block,
                    "trial_idx": int(parts[1]),
                    "latency_ms": float(parts[2]),
                    "reused": int(parts[3]),
                })
        if len(rows) >= trials:
            return rows[:trials]
        if len(rows) > len(best_rows):
            best_rows = rows
        last_err = f"rows={len(rows)}/{trials} cli_rc={cli.returncode} cli_err={cli.stderr.strip()} srv_err={serr.strip()}"

    if len(best_rows) >= max(1, int(trials * 0.8)):
        print(f"WARN partial block accepted: {task} got {len(best_rows)}/{trials} | {last_err}", flush=True)
        return best_rows

    print(f"WARN block skipped after retries: {task} | {last_err}", flush=True)
    return best_rows


def bootstrap_ci(arr: np.ndarray, q: float, seed: int, iters: int = 4000):
    rng = np.random.default_rng(seed)
    n = len(arr)
    idx = rng.integers(0, n, size=(iters, n))
    est = np.percentile(arr[idx], q, axis=1)
    lo = float(np.percentile(est, 2.5))
    hi = float(np.percentile(est, 97.5))
    pt = float(np.percentile(arr, q))
    assert lo <= hi
    return pt, lo, hi


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--lib-path", required=True)
    parser.add_argument("--cert-dir", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--profiles", default="ed25519,mldsa44_cold,mldsa44_res,mldsa65_cold,mldsa65_res,mldsa44_noval_res,mldsa65_noval_res")
    parser.add_argument("--blocks", type=int, default=40)
    parser.add_argument("--trials-per-block", type=int, default=25)
    parser.add_argument("--workers", type=int, default=14)
    parser.add_argument("--seed", type=int, default=2027)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_dir = Path(args.cert_dir)

    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    losses = [0, 1, 2, 5]
    rng = random.Random(args.seed)
    tasks = []
    for b in range(args.blocks):
        block_tasks = [{"profile": p, "loss": l, "trials": args.trials_per_block, "block": b}
                       for p in profiles for l in losses]
        rng.shuffle(block_tasks)
        tasks.extend(block_tasks)

    setup_namespaces(args.workers)
    all_rows = []
    completed_blocks = 0
    total_blocks = len(tasks)
    try:
        slot_queue = list(range(args.workers))
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            in_flight = {}
            task_iter = iter(tasks)
            for _ in range(min(args.workers, len(tasks))):
                t = next(task_iter)
                s = slot_queue.pop(0)
                in_flight[ex.submit(run_block, s, args.bin, args.lib_path, cert_dir, t)] = s
            while in_flight:
                done, _ = concurrent.futures.wait(in_flight.keys(), return_when=concurrent.futures.FIRST_COMPLETED)
                for fut in done:
                    s = in_flight.pop(fut)
                    try:
                        all_rows.extend(fut.result())
                    except Exception as exc:
                        print(f"WARN worker exception: {exc}", flush=True)
                    completed_blocks += 1
                    if completed_blocks % 100 == 0 or completed_blocks == total_blocks:
                        print(f"Progress: {completed_blocks}/{total_blocks} blocks ({len(all_rows)} trials)", flush=True)
                    slot_queue.append(s)
                    try:
                        t = next(task_iter)
                        ns = slot_queue.pop(0)
                        in_flight[ex.submit(run_block, ns, args.bin, args.lib_path, cert_dir, t)] = ns
                    except StopIteration:
                        pass
    finally:
        teardown_namespaces(args.workers)

    raw_csv = out_dir / "openssl357_quic_resumed_raw.csv"
    with raw_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["profile", "loss_pct", "block", "trial_idx", "latency_ms", "reused"])
        w.writeheader()
        w.writerows(all_rows)

    summary = []
    for p in profiles:
        for l in losses:
            vals = np.array([r["latency_ms"] for r in all_rows if r["profile"] == p and r["loss_pct"] == l])
            reused_rate = float(np.mean([r["reused"] for r in all_rows if r["profile"] == p and r["loss_pct"] == l])) if len(vals) else 0.0
            if len(vals) == 0:
                continue
            p50, p50_lo, p50_hi = bootstrap_ci(vals, 50, args.seed + 1)
            p95, p95_lo, p95_hi = bootstrap_ci(vals, 95, args.seed + 2)
            p99, p99_lo, p99_hi = bootstrap_ci(vals, 99, args.seed + 3)
            pto_thresh = 200.0 if ("noval_res" in p) else 400.0
            summary.append({
                "profile": p,
                "loss_pct": l,
                "n": int(len(vals)),
                "reused_rate": round(reused_rate, 4),
                "mean_ms": round(float(np.mean(vals)), 3),
                "p50_ms": round(p50, 3), "p50_lo": round(p50_lo, 3), "p50_hi": round(p50_hi, 3),
                "p95_ms": round(p95, 3), "p95_lo": round(p95_lo, 3), "p95_hi": round(p95_hi, 3),
                "p99_ms": round(p99, 3), "p99_lo": round(p99_lo, 3), "p99_hi": round(p99_hi, 3),
                "pto_rate": round(float(np.mean(vals >= pto_thresh)), 4),
            })

    sum_json = out_dir / "openssl357_quic_resumed_summary.json"
    sum_json.write_text(json.dumps(summary, indent=2))
    print(f"Completed {len(all_rows)} trials across {len(summary)} cells.")


if __name__ == "__main__":
    main()
