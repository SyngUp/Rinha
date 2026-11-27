#!/usr/bin/env python3
"""Benchmark and consistency harness for rinha classic dispatch derivation.

Pure Python standard library only. Measures best-of-N wall-clock times across
different --jobs settings, verifies byte-for-byte JSON identity against a
serial run (or saved baseline), measures import latency and fork pool startup
overhead, and reports speedup and CPU utilization estimates.

Usage:
  python3 tools/bench_dispatch.py <dispatch.xml> [--runs 3] [--jobs 1,2,4,auto]
                                  [--baseline /path/to/baseline.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing
import os
import resource
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor


def _noop(x: int) -> int:
    return x


def measure_import_ms(module: str, runs: int = 5) -> list[float]:
    code = (
        "import time; t0=time.perf_counter(); "
        f"import {module}; "
        "print(f'{(time.perf_counter()-t0)*1000:.3f}')"
    )
    samples = []
    for _ in range(runs):
        out = subprocess.check_output([sys.executable, "-c", code], text=True).strip()
        samples.append(float(out))
    return samples


def measure_pool_startup_ms(workers: int = 4, runs: int = 3) -> list[float]:
    ctx = (
        multiprocessing.get_context("fork")
        if os.name == "posix" and "fork" in multiprocessing.get_all_start_methods()
        else multiprocessing.get_context()
    )
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool:
            list(pool.map(_noop, range(workers)))
        samples.append((time.perf_counter() - t0) * 1000.0)
    return samples


def run_cli_once(xml_path: str, jobs_spec: str) -> tuple[float, float, bytes, str]:
    cmd = [sys.executable, "-m", "rinha", "classic", "key", xml_path, "--json"]
    if jobs_spec != "auto":
        cmd.extend(["--jobs", jobs_spec])

    ru_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True)
    wall = time.perf_counter() - t0
    ru_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu_time = (ru_after.ru_utime - ru_before.ru_utime) + (
        ru_after.ru_stime - ru_before.ru_stime
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit={proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}"
        )
    return wall, cpu_time, proc.stdout, proc.stderr.decode("utf-8", "replace")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark rinha classic key dispatch")
    parser.add_argument("dispatch_xml", help="path to a subPlaybackDispatch plist")
    parser.add_argument("--runs", type=int, default=3, help="runs per configuration (default: 3)")
    parser.add_argument(
        "--jobs",
        default="1,auto",
        help="comma-separated jobs specs, e.g. 1,2,4,auto (default: 1,auto)",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="optional baseline JSON file to compare byte-for-byte",
    )
    args = parser.parse_args(argv)

    specs = [s.strip() for s in args.jobs.split(",") if s.strip()]
    baseline_bytes: bytes | None = None
    if args.baseline:
        with open(args.baseline, "rb") as fh:
            baseline_bytes = fh.read()

    imp_classic = measure_import_ms("rinha.classic", runs=5)
    imp_dispatch = measure_import_ms("rinha.classic.dispatch", runs=5)
    pool_ms = measure_pool_startup_ms(workers=4, runs=3)

    print(f"CPU count: {os.cpu_count()}")
    print(
        f"import rinha.classic         : best={min(imp_classic):.2f} ms "
        f"(all={[round(x, 2) for x in imp_classic]})"
    )
    print(
        f"import rinha.classic.dispatch: best={min(imp_dispatch):.2f} ms "
        f"(all={[round(x, 2) for x in imp_dispatch]})"
    )
    print(
        f"fork pool(4) startup+teardown: best={min(pool_ms):.2f} ms "
        f"(all={[round(x, 2) for x in pool_ms]})"
    )
    print()

    summary: dict[str, dict] = {}
    ref_bytes = baseline_bytes
    ref_label = "baseline" if baseline_bytes is not None else None

    for spec in specs:
        walls = []
        cpus = []
        out_hash = None
        for r in range(args.runs):
            wall, cpu_t, stdout, stderr = run_cli_once(args.dispatch_xml, spec)
            if stderr:
                print(f"[warn] jobs={spec} run={r+1} unexpected stderr: {stderr!r}")
            h = hashlib.sha256(stdout).hexdigest()
            if ref_bytes is None:
                ref_bytes = stdout
                ref_label = f"jobs={spec}"
            elif stdout != ref_bytes:
                raise AssertionError(
                    f"JSON output mismatch for jobs={spec} run={r+1} vs {ref_label}!"
                )
            if out_hash is None:
                out_hash = h
            walls.append(wall)
            cpus.append(cpu_t)
            print(
                f"  jobs={spec:<4} run {r+1}/{args.runs}: "
                f"wall={wall:6.3f}s  cpu={cpu_t:6.3f}s  "
                f"avg_cores={cpu_t/wall if wall > 0 else 0:4.2f}x  sha256={h[:16]}"
            )
        best_idx = min(range(len(walls)), key=lambda i: walls[i])
        summary[spec] = {
            "best_wall": walls[best_idx],
            "best_cpu": cpus[best_idx],
            "all_walls": walls,
            "all_cpus": cpus,
            "sha256": out_hash,
            "bytes": len(ref_bytes) if ref_bytes else 0,
        }

    print()
    print("=== Summary (best-of-N) ===")
    serial_best = summary.get("1", {}).get("best_wall")
    for spec, info in summary.items():
        bw = info["best_wall"]
        bc = info["best_cpu"]
        speedup = f"{serial_best / bw:.2f}x" if serial_best else "-"
        print(
            f"  jobs={spec:<4} best_wall={bw:6.3f}s  cpu={bc:6.3f}s  "
            f"eff_cores={bc/bw if bw > 0 else 0:4.2f}x  speedup_vs_1={speedup}  "
            f"sha256={info['sha256'][:16]} ({info['bytes']} B)"
        )
    if baseline_bytes is not None:
        print(
            f"  Byte-for-byte identity vs baseline: PASS "
            f"(sha256={hashlib.sha256(baseline_bytes).hexdigest()[:16]})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
