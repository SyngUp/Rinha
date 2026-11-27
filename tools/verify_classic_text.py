# -*- coding: utf-8 -*-
"""Verify decrypted Classic subtitle (clcp) track against a reference MP4/M4V.

Checks:
  1. clcp sample count, offsets/sizes, and byte-for-byte equality vs reference;
  2. Every sample starts with size(4, BE) == sample_size followed by b"cdat";
  3. Subtitle sample entry in stsd stays "p608", and its inner box is "free"
     (or "sinf" when --expect-sinf is passed, e.g. for --keep-boxes outputs).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.decrypt_classic import boxes, find_box, track_samples


def clcp_stsd_info(buf):
    moov = find_box(buf, 0, len(buf), b"moov")
    if not moov:
        return None
    for typ, s, h, e in boxes(buf, moov[1], moov[2]):
        if typ != b"trak":
            continue
        mdia = find_box(buf, h, e, b"mdia")
        if not mdia:
            continue
        hdlr = find_box(buf, mdia[1], mdia[2], b"hdlr")
        if not hdlr or buf[hdlr[1] + 8:hdlr[1] + 12] != b"clcp":
            continue
        minf = find_box(buf, mdia[1], mdia[2], b"minf")
        stbl = find_box(buf, minf[1], minf[2], b"stbl") if minf else None
        stsd = find_box(buf, stbl[1], stbl[2], b"stsd") if stbl else None
        if not stsd:
            return None
        entries = []
        for et, es, eh, ee in boxes(buf, stsd[1] + 8, stsd[2]):
            children = [ct.decode("latin1") for ct, _, _, _ in boxes(buf, eh + 8, ee)]
            entries.append((et.decode("latin1"), children))
        return entries
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Verify clcp subtitle track decryption and boxes")
    ap.add_argument("candidate", help="Decrypted output m4v to verify")
    ap.add_argument("--ref", help="Reference fully decrypted m4v for byte-exact comparison")
    ap.add_argument(
        "--expect-sinf",
        action="store_true",
        help="Expect p608 child box to remain sinf (for --keep-boxes verification)",
    )
    a = ap.parse_args(argv)

    cand = open(a.candidate, "rb").read()
    moov_c = find_box(cand, 0, len(cand), b"moov")
    if not moov_c:
        print("FAIL: no moov box in candidate", file=sys.stderr)
        return 2

    samples_c = track_samples(cand, moov_c, b"clcp")
    if not samples_c:
        print("FAIL: no clcp samples in candidate", file=sys.stderr)
        return 2

    ok = True

    entries = clcp_stsd_info(cand)
    want_child = "sinf" if a.expect_sinf else "free"
    box_ok = bool(entries) and entries[0][0] == "p608" and want_child in entries[0][1]
    print("box_check: %s entries=%s (expect p608 + %s)" % ("PASS" if box_ok else "FAIL", entries, want_child))
    if not box_ok:
        ok = False

    cdat_ok = 0
    lt16 = 0
    h = hashlib.sha256()
    for i, (off, sz) in enumerate(samples_c):
        raw = cand[off:off + sz]
        h.update(raw)
        if sz < 16:
            lt16 += 1
        if sz >= 8:
            be_len = struct.unpack_from(">I", raw, 0)[0]
            tag = raw[4:8]
            if be_len == sz and tag == b"cdat":
                cdat_ok += 1
            else:
                print("  cdat mismatch sample #%d: sz=%d be_len=%d tag=%r" % (i, sz, be_len, tag))
    print(
        "cdat_check: %d/%d valid (lt16=%d, ge16=%d, sha256=%s)"
        % (cdat_ok, len(samples_c), lt16, len(samples_c) - lt16, h.hexdigest())
    )
    if cdat_ok != len(samples_c):
        ok = False

    if a.ref:
        ref = open(a.ref, "rb").read()
        moov_r = find_box(ref, 0, len(ref), b"moov")
        samples_r = track_samples(ref, moov_r, b"clcp") if moov_r else []
        if len(samples_c) != len(samples_r):
            print("ref_check: FAIL sample count mismatch cand=%d ref=%d" % (len(samples_c), len(samples_r)))
            ok = False
        else:
            matched = 0
            total_bytes = 0
            for i, ((oc, sc), (or_, sr)) in enumerate(zip(samples_c, samples_r)):
                bc = cand[oc:oc + sc]
                br = ref[or_:or_ + sr]
                total_bytes += sc
                if bc == br:
                    matched += 1
                else:
                    print("  byte mismatch sample #%d: len_c=%d len_r=%d" % (i, sc, sr))
            print("ref_check: %d/%d samples byte-exact (%d bytes)" % (matched, len(samples_c), total_bytes))
            if matched != len(samples_c):
                ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
