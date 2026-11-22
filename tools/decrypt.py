# -*- coding: utf-8 -*-
"""
Apple Music fMP4 (SAMPLE-AES / cbcs) sample decryptor.

Usage:
    python3 decrypt.py in.mp4 out.mp4 --content-key HEX [--prefetch-key HEX]

Input file, output file and --content-key are all required; the script ships
no default paths and no per-track keys. Derive a track key with rinha first:

    python3 -m rinha extract <contentKey> --android-id <hex> -d <device-id>

Rules implemented here:
  * every sample is decrypted on its own with AES-128-CBC, using the
    default_constant_IV from the tenc box;
  * only whole 16-byte blocks are encrypted; a trailing partial block stays
    plaintext and is left untouched;
  * all whole blocks are decrypted in one AES-128-ECB batch, then CBC
    chaining is applied per sample.
"""
import hashlib
import os
import struct
import subprocess
import sys

# Global AES-128 key for prefetch (P000000000/s1/e1) segments.
DEFAULT_PREFETCH_KEY = "32b8ade1769e26b1ffb8986352793fc6"


def u32(b, o):
    return struct.unpack(">I", b[o:o + 4])[0]


def top_boxes(d):
    pos, out = 0, []
    while pos + 8 <= len(d):
        size, typ = u32(d, pos), bytes(d[pos + 4:pos + 8])
        if size == 0:
            size = len(d) - pos
        out.append((typ, pos, size))
        pos += size
    return out


def find_box(buf, start, end, path):
    q = start
    while q + 8 <= end:
        size, typ = u32(buf, q), bytes(buf[q + 4:q + 8])
        if size < 8:
            return None
        if typ == path[0]:
            if len(path) == 1:
                return (q, size)
            r = find_box(buf, q + 8, q + size, path[1:])
            if r:
                return r
        q += size
    return None


class Ecb:
    """Batch AES-128-ECB through the system openssl binary via temp files."""

    def __init__(self, tmpdir):
        self.tmpdir = tmpdir
        os.makedirs(tmpdir, exist_ok=True)

    def run(self, data, key, decrypt):
        fin = os.path.join(self.tmpdir, "in.bin")
        fout = os.path.join(self.tmpdir, "out.bin")
        with open(fin, "wb") as f:
            f.write(data)
        args = ["openssl", "enc", "-aes-128-ecb", "-d" if decrypt else "-e",
                "-nopad", "-K", key.hex(), "-in", fin, "-out", fout]
        r = subprocess.run(args, capture_output=True)
        if r.returncode != 0:
            raise RuntimeError("openssl failed: " + r.stderr.decode("utf-8", "replace")[:400])
        with open(fout, "rb") as f:
            out = f.read()
        os.remove(fin)
        os.remove(fout)
        if len(out) != len(data):
            raise RuntimeError("openssl output length %d != %d" % (len(out), len(data)))
        return out


def parse(d):
    """Parse the stsd entries and all sample tables; returns (entries, samples)."""
    boxes = top_boxes(d)
    moov = next(b for b in boxes if b[0] == b"moov")
    stsd_off, _ = find_box(d, moov[1] + 8, moov[1] + moov[2],
                           [b"trak", b"mdia", b"minf", b"stbl", b"stsd"])
    count = u32(d, stsd_off + 12)

    entries, o = [], stsd_off + 16
    for _ in range(count):
        esz = u32(d, o)
        e = {"type": bytes(d[o + 4:o + 8]), "off": o, "size": esz,
             "format": None, "scheme": None, "iv": None}
        sinf = find_box(d, o + 36, o + esz, [b"sinf"])  # AudioSampleEntry header is 36 B
        if sinf:
            frma = find_box(d, sinf[0] + 8, sinf[0] + sinf[1], [b"frma"])
            if frma:
                e["format"] = bytes(d[frma[0] + 8:frma[0] + 12])
            schm = find_box(d, sinf[0] + 8, sinf[0] + sinf[1], [b"schm"])
            if schm:
                e["scheme"] = bytes(d[schm[0] + 12:schm[0] + 16])
            tenc = find_box(d, sinf[0] + 8, sinf[0] + sinf[1], [b"schi", b"tenc"])
            if tenc:
                e["iv"] = bytes(d[tenc[0] + tenc[1] - 16:tenc[0] + tenc[1]])
        entries.append(e)
        o += esz

    samples = []
    for typ, off, size in boxes:
        if typ != b"moof":
            continue
        tfhd = trun = None
        q = off + 8
        while q + 8 <= off + size:
            sz, tp = u32(d, q), bytes(d[q + 4:q + 8])
            if tp == b"traf":
                r = q + 8
                while r + 8 <= q + sz:
                    s2, t2 = u32(d, r), bytes(d[r + 4:r + 8])
                    if t2 == b"tfhd":
                        tfhd = (r, s2)
                    elif t2 == b"trun":
                        trun = (r, s2)
                    r += s2
            q += sz

        t = tfhd[0]
        tflags = u32(d, t + 8) & 0xFFFFFF
        p = t + 16
        if tflags & 0x01:
            p += 8
        if tflags & 0x02:
            sdi = u32(d, p)
            p += 4
        else:
            sdi = 1
        default_size = u32(d, p) if tflags & 0x10 else None

        tr = trun[0]
        rflags = u32(d, tr + 8) & 0xFFFFFF
        scnt = u32(d, tr + 12)
        q2 = tr + 16
        data_off = 0
        if rflags & 0x01:
            data_off = struct.unpack(">i", d[q2:q2 + 4])[0]
            q2 += 4
        if rflags & 0x04:
            q2 += 4
        sizes = []
        for _ in range(scnt):
            if rflags & 0x100:
                q2 += 4
            if rflags & 0x200:
                sizes.append(u32(d, q2))
                q2 += 4
            else:
                sizes.append(default_size)
            if rflags & 0x400:
                q2 += 4
            if rflags & 0x800:
                q2 += 4
        if any(s is None for s in sizes):
            raise RuntimeError("fragment moof@%d has no sample sizes" % off)
        cur = off + data_off
        for s in sizes:
            samples.append([cur, s, sdi])
            cur += s
    return entries, samples


def main():
    args = [a for a in sys.argv[1:]]
    opts = {"--prefetch-key": DEFAULT_PREFETCH_KEY, "--content-key": None}
    pos = []
    i = 0
    while i < len(args):
        if args[i] in opts:
            opts[args[i]] = args[i + 1]
            i += 2
        else:
            pos.append(args[i])
            i += 1
    if not opts["--content-key"]:
        sys.exit("error: --content-key is required; derive the 32-hex-character track key first")

    if len(pos) < 2:
        sys.exit("error: input and output files are required.\n"
                 "usage: python3 decrypt.py <in.mp4> <out.mp4> --content-key HEX")
    src, dst = pos[0], pos[1]

    keys = {1: bytes.fromhex(opts["--prefetch-key"]),
            2: bytes.fromhex(opts["--content-key"])}

    d = bytearray(open(src, "rb").read())
    entries, samples = parse(d)
    for e in entries:
        print("entry %s format=%s scheme=%s constant_iv=%s"
              % (e["type"], e["format"], e["scheme"], e["iv"].hex() if e["iv"] else None))
    print("samples: %d, %d bytes" % (len(samples), sum(s[1] for s in samples)))
    last = samples[-1]
    if last[0] + last[1] > len(d):
        raise RuntimeError("sample table runs past the end of the file")

    for _, _, sdi in samples:
        if sdi not in keys:
            raise RuntimeError("unknown sample_description_index: %d" % sdi)

    ecb = Ecb(os.path.join(os.path.dirname(dst) or ".", "tmp"))

    # 1) group by key and decrypt every whole block in one ECB pass
    blobs = {}
    for sdi in sorted(keys):
        full = [(off, sz) for off, sz, s in samples if s == sdi and sz >= 16]
        if not full:
            continue
        blob = b"".join(bytes(d[off:off + (sz // 16) * 16]) for off, sz in full)
        if len(blob) % 16:
            raise RuntimeError("whole-block data is not aligned: %d" % len(blob))
        blobs[sdi] = ecb.run(blob, keys[sdi], True)
        print("ECB-decrypted key%d: %d bytes (%d blocks)" % (sdi, len(blob), len(blob) // 16))

    # 2) CBC chaining inside each sample; partial blocks stay plaintext
    cur = dict.fromkeys(blobs, 0)
    plain = {}
    partial = 0
    for idx, (off, size, sdi) in enumerate(samples):
        nb = size // 16
        n = nb * 16
        iv = entries[sdi - 1]["iv"] or bytes(16)
        dec = blobs[sdi][cur[sdi]:cur[sdi] + n] if nb else b""
        cur[sdi] += n
        if nb:
            mask = iv + bytes(d[off:off + n - 16])
            body = (int.from_bytes(dec, "big") ^ int.from_bytes(mask, "big")).to_bytes(n, "big")
        else:
            body = b""
        plain[idx] = body + bytes(d[off + n:off + size])
        if size - n:
            partial += 1
    print("partial trailing blocks kept as plaintext: %d samples" % partial)

    # 3) write back and drop the encryption metadata
    out = bytearray(d)
    for idx, (off, size, sdi) in enumerate(samples):
        pt = plain[idx]
        if len(pt) != size:
            raise RuntimeError("sample %d length mismatch" % idx)
        out[off:off + size] = pt
    for e in entries:
        if bytes(out[e["off"] + 4:e["off"] + 8]) == b"enca":
            out[e["off"] + 4:e["off"] + 8] = b"alac"
        sinf = find_box(out, e["off"] + 36, e["off"] + e["size"], [b"sinf"])
        if sinf:
            out[sinf[0] + 4:sinf[0] + 8] = b"free"

    with open(dst, "wb") as f:
        f.write(out)
    print("wrote %s (%d bytes) sha256=%s"
          % (dst, len(out), hashlib.sha256(out).hexdigest()[:16]))


if __name__ == "__main__":
    main()

