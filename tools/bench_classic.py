#!/usr/bin/env python3
"""Benchmark rinha.classic audio/text VM key derivation (pure stdlib)."""
from __future__ import annotations

import argparse
import hashlib
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# sinf2 inputs are passed on the command line: --audio PATH / --text PATH
DEFAULT_AUDIO = None
DEFAULT_TEXT = None

EXPECTED = {
    "audio": {
        "key": "09b54b48d9b379d7b4c1c863124550ce",
        "iv": "f5a085d3e63cd39d75c02640a5274a27",
        "rk_sha16": "bed98cfa3b486b20",
        "steps": 2644911,
    },
    "text": {
        "key": "5b28ad9268039fbfe4d3406a2d44e7a1",
        "iv": "22219eb5cc34a398e0569da973c72b40",
        "rk_sha16": "c3f4c2c68675ca68",
        "steps": 3019941,
    },
}

BASELINE_SEC = {"audio": 9.43, "text": 8.66}


def bench_import() -> float:
    t0 = time.perf_counter()
    subprocess.run(
        [sys.executable, "-c", "import rinha.classic"], cwd=str(ROOT),
        check=True,
    )
    return (time.perf_counter() - t0) * 1000.0


def run_one(track: str, data: bytes, runs: int):
    from rinha.classic import audio, text

    fn = audio.derive_audio_key_iv if track == "audio" else text.derive_text_key_iv
    times = []
    last = None
    for _ in range(runs):
        t0 = time.perf_counter()
        key, iv, rk, steps = fn(data)
        dt = time.perf_counter() - t0
        times.append(dt)
        last = (key, iv, rk, steps)
    key, iv, rk, steps = last
    exp = EXPECTED[track]
    ok_key = key.hex() == exp["key"]
    ok_iv = iv.hex() == exp["iv"]
    rk_sha = hashlib.sha256(b"".join(w.to_bytes(4, "little") for w in rk)).hexdigest()[:16]
    return {
        "track": track,
        "times": times,
        "median": statistics.median(times),
        "best": min(times),
        "steps": steps,
        "key": key.hex(),
        "iv": iv.hex(),
        "ok": ok_key and ok_iv and len(rk) == 88 and rk_sha == exp["rk_sha16"] and steps == exp["steps"],
        "rk_sha16": rk_sha,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--audio", default=DEFAULT_AUDIO, help="audio-track sinf2.der to benchmark")
    ap.add_argument("--text", default=DEFAULT_TEXT, help="text/subtitle sinf2.der to benchmark")
    ap.add_argument("--tracks", nargs="+", default=["audio", "text"], choices=["audio", "text"])
    ap.add_argument("--baseline-audio", type=float, default=BASELINE_SEC["audio"])
    ap.add_argument("--baseline-text", type=float, default=BASELINE_SEC["text"])
    args = ap.parse_args()

    baselines = {"audio": args.baseline_audio, "text": args.baseline_text}
    paths = {"audio": args.audio, "text": args.text}

    imp_ms = bench_import()
    print(f"import rinha.classic: {imp_ms:.2f} ms")
    all_ok = True
    for tr in args.tracks:
        if not paths[tr]:
            ap.error("--%s PATH is required for --tracks %s" % (tr, tr))
        data = Path(paths[tr]).read_bytes()
        r = run_one(tr, data, args.runs)
        sp_med = baselines[tr] / r["median"]
        sp_best = baselines[tr] / r["best"]
        t_str = ", ".join(f"{t:.3f}s" for t in r["times"])
        status = "OK" if r["ok"] else "MISMATCH"
        if not r["ok"]:
            all_ok = False
        print(
            f"[{tr}] {status} | old={baselines[tr]:.2f}s -> new_median={r['median']:.3f}s ({sp_med:.2f}x) "
            f"| best={r['best']:.3f}s ({sp_best:.2f}x) | runs=[{t_str}] "
            f"| steps={r['steps']} | rk_sha16={r['rk_sha16']} "
            f"| key={r['key']} iv={r['iv']}"
        )
    if not all_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
