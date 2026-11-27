# -*- coding: utf-8 -*-
"""Classic (sinf/sinf2) track decryptor.

Usage:
    # 1) keys on the command line
    python3 tools/decrypt_classic.py in.m4v out.m4v \
        --audio-key HEX --audio-iv HEX --video-key HEX --video-iv HEX \
        [--text-key HEX --text-iv HEX]

    # 2) keys from JSON ({"tracks":{"audio":{"key","iv"},"video":{...},"text":{...}}})
    #    ("subtitle" is accepted as an alias for "text")
    python3 tools/decrypt_classic.py in.m4v out.m4v --keys-json keys.json

    Optional: --tracks audio|video|text|both|all (default both; both = audio+video,
    all = audio+video+text); --keep-boxes leaves sample-entry and sinf boxes untouched.

Rules (measured, 2026-11):
  * audio (soun): every sample is decrypted as one AES-128-CBC run, rounded
    down to a multiple of 16 bytes;
  * video (vide): starting at sample offset 16, 32 bytes are decrypted out of
    every 512-byte stride, CBC chained across blocks; the trailing block uses
    its 16-byte aligned prefix. The first 16 bytes of a sample (the leading NAL
    header) stay plaintext;
  * text / subtitle (clcp): sample layout is size(4, BE) + "cdat" + CEA-608
    payload. Only the leading (len // 16) * 16 bytes are decrypted with
    AES-128-CBC (IV reset per sample); trailing bytes (<16 B) and samples
    shorter than 16 bytes stay plaintext;
  * after decryption the enca/encv/sinf boxes are renamed to mp4a/avc1/free
    so players decode the tracks as plaintext. The subtitle sample entry (p608)
    keeps its name while its inner sinf box is renamed to free.

The AES backend is picked by availability: pycryptodome -> cryptography ->
rinha.aes (pure Python, slow but dependency free).
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _pick_backend():
    try:
        from Crypto.Cipher import AES as _A

        return "pycryptodome", lambda k, iv, d: _A.new(k, _A.MODE_CBC, iv).decrypt(d)
    except Exception:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        def _cbc(k, iv, d):
            dec = Cipher(algorithms.AES(k), modes.CBC(iv)).decryptor()
            return dec.update(d) + dec.finalize()

        return "cryptography", _cbc
    except Exception:
        pass
    from rinha import aes as _ra

    return "rinha.aes(pure)", lambda k, iv, d: _ra.cbc_decrypt(k, iv, d)


BACKEND, CBC = _pick_backend()

VIDEO_OFFSET = 16
VIDEO_STRIDE = 512
VIDEO_CHUNK = 32


def boxes(buf, start, end):
    pos = start
    while pos + 8 <= end:
        size, typ = struct.unpack_from(">I4s", buf, pos)
        hdr = 8
        if size == 1:
            size = struct.unpack_from(">Q", buf, pos + 8)[0]
            hdr = 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            return
        yield typ, pos, pos + hdr, pos + size
        pos += size


def find_box(buf, start, end, want):
    for typ, s, h, e in boxes(buf, start, end):
        if typ == want:
            return (s, h, e)
    return None


def track_samples(buf, moov, handler):
    for typ, s, h, e in boxes(buf, moov[1], moov[2]):
        if typ != b"trak":
            continue
        mdia = find_box(buf, h, e, b"mdia")
        if not mdia:
            continue
        hdlr = find_box(buf, mdia[1], mdia[2], b"hdlr")
        if not hdlr or buf[hdlr[1] + 8:hdlr[1] + 12] != handler:
            continue
        minf = find_box(buf, mdia[1], mdia[2], b"minf")
        stbl = find_box(buf, minf[1], minf[2], b"stbl") if minf else None
        if not stbl:
            continue
        stsz = find_box(buf, stbl[1], stbl[2], b"stsz")
        stsc = find_box(buf, stbl[1], stbl[2], b"stsc")
        stco = find_box(buf, stbl[1], stbl[2], b"stco")
        co64 = find_box(buf, stbl[1], stbl[2], b"co64")
        if not (stsz and stsc and (stco or co64)):
            continue
        sample_size, sample_count = struct.unpack_from(">II", buf, stsz[1] + 4)
        if sample_size:
            sizes = [sample_size] * sample_count
        else:
            sizes = list(struct.unpack_from(">%dI" % sample_count, buf, stsz[1] + 12))
        if stco:
            cc = struct.unpack_from(">I", buf, stco[1] + 4)[0]
            chunks = list(struct.unpack_from(">%dI" % cc, buf, stco[1] + 8))
        else:
            cc = struct.unpack_from(">I", buf, co64[1] + 4)[0]
            chunks = list(struct.unpack_from(">%dQ" % cc, buf, co64[1] + 8))
        n = struct.unpack_from(">I", buf, stsc[1] + 4)[0]
        entries = [struct.unpack_from(">III", buf, stsc[1] + 8 + 12 * i) for i in range(n)]
        out = []
        si = 0
        for ci, coff in enumerate(chunks):
            cnum = ci + 1
            spc = entries[0][1]
            for fc, k, _ in entries:
                if cnum >= fc:
                    spc = k
            off = coff
            for _ in range(spc):
                if si >= sample_count:
                    break
                out.append((off, sizes[si]))
                off += sizes[si]
                si += 1
        return out
    return []


def decrypt_audio(buf, samples, key, iv):
    n = 0
    for off, size in samples:
        nblk = (size // 16) * 16
        if nblk <= 0:
            continue
        buf[off:off + nblk] = CBC(key, iv, bytes(buf[off:off + nblk]))
        n += 1
    return n


def decrypt_video(buf, samples, key, iv):
    n = 0
    for off, size in samples:
        chunks = []
        p = VIDEO_OFFSET
        while p < size:
            nblk = min(VIDEO_CHUNK, size - p) // 16 * 16
            if nblk > 0:
                chunks.append((p, nblk))
            p += VIDEO_STRIDE
        if not chunks:
            continue
        cat = b"".join(bytes(buf[off + p:off + p + k]) for p, k in chunks)
        pt = CBC(key, iv, cat)
        q = 0
        for p, k in chunks:
            buf[off + p:off + p + k] = pt[q:q + k]
            q += k
        n += 1
    return n


def decrypt_text(buf, samples, key, iv):
    """Decrypt subtitle (clcp) samples in place.

    Sample layout is size(4, BE) + b"cdat" + CEA-608 payload. Only the leading
    (size // 16) * 16 bytes are AES-128-CBC decrypted (IV reset per sample);
    trailing bytes and samples shorter than 16 bytes stay plaintext.
    Returns the number of samples processed.
    """
    n = 0
    for off, size in samples:
        nblk = (size // 16) * 16
        if nblk > 0:
            buf[off:off + nblk] = CBC(key, iv, bytes(buf[off:off + nblk]))
        n += 1
    return n


def patch_boxes(buf):
    data = bytes(buf)
    nv = na = ns = 0
    for tag, new in ((b"drms", b"mp4a"), (b"drmi", b"avc1"), (b"sinf", b"free")):
        start = 0
        while True:
            i = data.find(tag, start)
            if i < 4:
                break
            start = i + 4
            size = int.from_bytes(data[i - 4:i], "big")
            if size < 8 or i - 4 + size > len(data):
                continue
            buf[i:i + 4] = new
            data = bytes(buf)
            if new == b"mp4a":
                na += 1
            elif new == b"avc1":
                nv += 1
            else:
                ns += 1
    return nv, na, ns



def collect_keys(a, ap=None):
    keys = {"audio": None, "video": None, "text": None}
    if a.keys_json:
        with open(a.keys_json, "r", encoding="utf-8") as fh:
            meta = json.load(fh)
        tracks = meta.get("tracks", meta) if isinstance(meta, dict) else {}
        if isinstance(tracks, dict):
            for name, aliases in (
                ("audio", ("audio",)),
                ("video", ("video",)),
                ("text", ("text", "subtitle")),
            ):
                t = None
                for alias in aliases:
                    cand = tracks.get(alias)
                    if isinstance(cand, dict):
                        t = cand
                        break
                if t and t.get("key") and t.get("iv"):
                    keys[name] = (bytes.fromhex(t["key"]), bytes.fromhex(t["iv"]))
    for name, k_arg, iv_arg in (
        ("audio", a.audio_key, a.audio_iv),
        ("video", a.video_key, a.video_iv),
        ("text", a.text_key, a.text_iv),
    ):
        if k_arg or iv_arg:
            if not (k_arg and iv_arg):
                msg = "both --%s-key and --%s-iv must be provided together" % (name, name)
                if ap is not None:
                    ap.error(msg)
                raise ValueError(msg)
            keys[name] = (bytes.fromhex(k_arg), bytes.fromhex(iv_arg))
    return keys


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Decrypt Classic tracks (audio/video/text) with explicit key and IV"
    )
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--audio-key")
    ap.add_argument("--audio-iv")
    ap.add_argument("--video-key")
    ap.add_argument("--video-iv")
    ap.add_argument("--text-key", help="subtitle (clcp) AES-128-CBC key in hex")
    ap.add_argument("--text-iv", help="subtitle (clcp) AES-128-CBC IV in hex")
    ap.add_argument(
        "--keys-json",
        help="JSON file holding tracks.audio / tracks.video / tracks.text (or subtitle) key and iv",
    )
    ap.add_argument(
        "--tracks",
        choices=["both", "audio", "video", "text", "all"],
        default="both",
        help="tracks to decrypt: both=audio+video (default), all=audio+video+text, or a single track",
    )
    ap.add_argument(
        "--keep-boxes",
        action="store_true",
        help="leave sample-entry and sinf boxes untouched (including p608/sinf)",
    )
    a = ap.parse_args(argv)

    keys = collect_keys(a, ap)
    if a.tracks == "both":
        want = ["audio", "video"]
    elif a.tracks == "all":
        want = ["audio", "video", "text"]
    else:
        want = [a.tracks]
    for name in want:
        if not keys[name]:
            ap.error("missing %s key/IV (--%s-key/--%s-iv or --keys-json)" % (name, name, name))

    buf = bytearray(open(a.input, "rb").read())
    moov = find_box(buf, 0, len(buf), b"moov")
    if not moov:
        print("no moov box", file=sys.stderr)
        return 2

    stats = {}
    if "audio" in want:
        samples = track_samples(buf, moov, b"soun")
        k, iv = keys["audio"]
        stats["audio"] = (len(samples), decrypt_audio(buf, samples, k, iv))
    if "video" in want:
        samples = track_samples(buf, moov, b"vide")
        k, iv = keys["video"]
        stats["video"] = (len(samples), decrypt_video(buf, samples, k, iv))
    if "text" in want:
        samples = track_samples(buf, moov, b"clcp")
        k, iv = keys["text"]
        stats["text"] = (len(samples), decrypt_text(buf, samples, k, iv))
    if not a.keep_boxes:
        patch_boxes(buf)

    open(a.output, "wb").write(bytes(buf))
    print("backend:", BACKEND)
    for name, (total, done) in stats.items():
        print("%s: %d/%d samples decrypted" % (name, done, total))
    print("written:", a.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
