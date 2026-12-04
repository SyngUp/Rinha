# rinha architecture

How rinha is put together, how a key travels from input bytes to a 16-byte
AES-128 key, and where each stage lives. Algorithmic description only: no
device fingerprints, no credentials.

## 1. Overview

There are two kinds of input:

- **contentKey**: a 452-byte (compact) or 468-byte (extended) container,
  sealed for the identity of a specific device, carrying the track CBC IV and
  the material the key is derived from.
- **sinf2.der**: the metadata of an older Classic track, carrying the per-track
  wrapper box and the IV.

Both produce the same pair: a 16-byte AES-128 key and a 16-byte CBC IV. rinha
derives keys only; it never decrypts media.

Entry points:

```python
from rinha import extract                        # contentKey -> KeyResult
from rinha.classic import derive_track_key_iv   # sinf2 -> (key, iv, steps)
```

## 2. Modules

| Module | Role |
| --- | --- |
| `rinha/contentkey.py` | container parsing, length and magic validation |
| `rinha/prf.py` | two-stage ARX PRF, device string to tail1 |
| `rinha/unwrap.py` | device identity, KEY1 derivation, three-pass CBC unwrap, 90-byte material |
| `rinha/kernel.py` | integer kernel, 90-byte material to selector and 16-byte key |
| `rinha/constants.py` | static constants, 8x256 final mapping, prefetch key and IV |
| `rinha/data/tables.zlib` | packed lookup tables used by the kernel |
| `rinha/aes.py` | stdlib-only AES-128 (CBC decrypt, key schedule) |
| `rinha/extract.py` | top-level orchestration, result object, fallback rules |
| `rinha/cli.py` | command line entry point |
| `rinha/classic/*` | Classic track derivation (section 9) |
| `tools/*.py` | helper scripts, not shipped in the package |

## 3. The contentKey container

```text
offset 0   : 00 05            magic
offset 2   : body length (BE) 448 or 464
offset 4   : body             CBC ciphertext
```

- Compact form: 452 bytes total, 448-byte body. Extended form: 468 bytes total,
  464-byte body.
- The length declared at offset 2..3 must equal `len(raw) - 4`, otherwise
  `ContentKeyError`.
- The variant names `compact` / `extended` describe length only: the extended
  form is used both for the prefetch placeholder and for ordinary per-track
  keys, so it must never be used alone to classify a key.

## 4. Device identity and tail1

`DeviceIdentity` has two fields:

| Field | Source | Constraint |
| --- | --- | --- |
| `device_id` | the device `device_infos[8]` string | 8..80 bytes, ASCII |
| `cert_part2` | payload `[1:21]` of client certificate extension 1.2.840.113635.100.6.13.1.3 | 20 bytes |

A missing `device_id` raises `IdentityError` with no built-in fallback.
`cert_part2` defaults to `constants.DEFAULT_CERT_OID_PART2`, the fixed payload of
the stock client certificate, which does not vary per device or account.

`prf.derive_tail1` is a two-stage PRF sharing one ARX network:

1. Stage 1 emits `N = 80 + (5 - sum(inp[i % n] for i in range(n + 355))) % 121`
   bytes; stage 2 always emits 20 bytes.
2. State `A[328]` starts as `A[i] = inp[i % n]` and runs 1312 steps:

   ```text
   A[i] = ((A[i] ^ rol8(A[(i-13)%328], 3))
           + rol8(A[(i-57)%328], 5)
           - rol8(A[(i-155)%328], 7)) & 0xFF
   ```

3. Stage 1 uses the static tables `B1_INIT` / `RO1`, stage 2 uses `B2_INIT` /
   `RO2`, in a combined 64+64-byte round over the same state.
4. `A`, `B` and `C` are folded into `O[N]`, followed by a 256-step ARX rotate
   fold.
5. Output masking: stage 1 applies `^ 0x35`, stage 2 emits
   `(raw + 0x40) & 0xFF`.

The 20-byte `tail1_raw` is truncated to 18 bytes, and each byte becomes
`(b + 0xC0) & 0xFF` to form `tail1`.

## 5. KEY1 derivation

```text
KEY1 = SHA1(SEC16 || KEY1_SALT || SHA1(tail1 || cert_part2))[:16]
```

`SEC16` is a 16-byte static constant; `KEY1_SALT` is an 8-byte static constant
that the stock client bakes in at build time, which is why rinha does not expose
it as an option. `--key1` skips this step entirely by taking 16 bytes of KEY1
directly.

## 6. Three-pass unwrap

With `body = raw[4:]`:

```text
stage1 = CBC_decrypt(KEY1, IV1,  body)            # all 448 or 464 bytes
KEY2   = stage1[-16:]
KEY3   = CBC_decrypt(KEY2, IV2A, stage1[:16])     # first block only
plain  = CBC_decrypt(KEY3, IV2B, stage1[16:-16])  # the middle
```

The first pass decrypts the whole body. The second pass uses the last 16 bytes of
the first result as its key and decrypts only the first block, producing `KEY3`.
The third pass decrypts the middle with `KEY3`; the trailing 16 bytes exist only
to supply `KEY2` and are not part of the plaintext.

### 6.1 Structure check

With `strict=True` three TLV markers are validated:

| Offset | Expected | Meaning |
| --- | --- | --- |
| `0x20` | `05 00 17` | type and length marker |
| `0x3A` | `06 00 10` | IV section header |
| `0x4D` | `11 00 33` | following section header |

Any mismatch raises `UnwrapError`, pointing at a device identity that does not
match the contentKey. `--no-strict` disables the check.

### 6.2 Extracted intermediates

| Expression | Length | Purpose |
| --- | --- | --- |
| `plain[0x3D:0x4D]` | 16 | track CBC IV |
| `KEY3 ^ C_MAT` | 16 | `mat16` |
| `unmask(plain[0x50:0x80], K16) + unmask(plain[0x80:0x83], K64)` | 51 | `mat16_67` |
| `unmask(plain[0x23:0x3A], K1)` | 23 | `b1` |

`unmask(a, mask)` is `(a ^ 0x01) ^ mask`. The three pieces add up to exactly
16 + 51 + 23 = 90 bytes, the input of the integer kernel.

## 7. The integer kernel

`kernel.derive_raw_key_words` takes those 90 bytes, maps the internal tables into
linear address regions, runs straight-line integer code and returns
`(sel, (w0, w1, w2, w3))`. `derive_aes_key` then indexes the selector table:

```text
key[i] = FINAL_LUT[sel][byte_i]        i = 0..15
```

`FINAL_LUT` is the pre-merged form of eight 256-byte tables, written out in
`constants.py` so nothing is rebuilt at run time.

The remaining lookup data is packed in `rinha/data/tables.zlib`: zlib, magic
`RNHTBL01` in the first 8 bytes, then nine little-endian uint32 lengths, then the
sections:

| Section | Content | Size |
| --- | --- | --- |
| 0 | read-only area `ro` | 64 KiB |
| 1 | read-only area `ro2` | 128 KiB |
| 2 | `ta` initial state | 0x1188 |
| 3 | `TA_L08`, 8 slices | 4488 bytes each |
| 4 | `TA_MID`, 8 slices | 4488 bytes each |
| 5 | `TB_MID`, 8 slices | 53948 bytes each |
| 6 | `TA_FIN`, 8 slices | 4488 bytes each |
| 7 | `TB_FIN`, 8 slices | 53948 bytes each |
| 8 | 12 extra pages | 4096 bytes each |

Reads are dispatched by linear address: `0x7FFFBF55F000` is `ta`,
`0x7FFFBF5A5000` is `tb`, `0x7FFFBDFF0000` is `ro`, `0x7FFFBE110000` is `ro2`,
and anything else lands in one of the twelve extra pages. The tables are
decompressed on first use and cached at module level; a different file can be
passed explicitly.

## 8. Orchestration and fallback

`extract()` runs: parse the container, resolve KEY1 (identity or `--key1`),
three-pass unwrap, classify by key URI, derive the key in the kernel.

- If the URI inside the payload is the prefetch placeholder (of the form
  `.../p000000000/s1/e1`) the result is `kind="prefetch"`, otherwise
  `kind="content"`.
- When a 468-byte form fails to unwrap, the built-in prefetch constants are
  returned with `verified=False` and a warning on stderr: that form is often the
  prefetch placeholder itself, so a mismatched identity is expected.
- A 452-byte form never falls back; it raises.

`KeyResult` is a frozen dataclass with `key`, `iv`, `kind`, `skd_uri`, `sel`,
`variant`, `verified`, plus the `key_hex` / `iv_hex` properties and `to_dict()`.
`sel` is set only when the kernel reported a selector; prefetch results carry
`None`.

## 9. Classic tracks

A Classic track has no contentKey, only `sinf2.der`. The shared entry point is
`rinha.classic.tracks`: it dispatches per track type, and the IV is always the
16-byte plaintext of the **last** `04 10` block in `sinf2` - nested boxes match
by accident, so only the final occurrence is the real IV.

```python
def iv_from_sinf2(sinf2_bytes: bytes) -> bytes      # plaintext of the last 04 10
def derive_track_key_iv(sinf2_bytes, track)         # -> (key, iv, steps)
```

`classic/__init__.py` imports lazily: the audio path pulls a 2.4 MB instruction IR
and an 833 KB data image, the subtitle path pulls the VM#3 tables, so a plain
`import rinha.classic` stays cheap.

### 9.1 Audio

Data: `r2_audio_vm_vreginit.bin`, `r5_vm_ir.json`, `r5_dataimg.bin` and its json.

Flow: take the `05 00 00 02` block of `sinf2`, run whole-machine x86 emulation
(instructions pre-translated to IR; `vm_bc.py` is the bytecode executor,
`vm_gen.py` the 247-block straight-line core), capture 88 RK words at
`rip == 0x5679C7` and hand them to `decode.derive_rk88`.

### 9.2 RK88 decoding

`classic/decode.py` turns 88 32-bit RK words into a 16-byte key: for each output
byte, four inverse tables `M_INV` handle the four byte lanes of the word
(`>>24`, `>>16`, `>>8`, `& 0xff`) and the results are combined in a fixed order.
The subtitle track uses its own `M_INV_KR6_TEXT` set; audio and video use the
default one.

### 9.3 Video

Flow: `sinf2` drives 13500 bytecode instructions (`r54_vm_insns.bin` plus two
read-only tables), `vm_bc.py` executes them into a 320-byte `d98`, then `d98`
goes through GF(2) elimination that solves an 8x8 matrix per byte, and the matrix
recovers the round key from the AES key schedule, yielding the AES-128 key.

### 9.4 Subtitle

Flow: `sinf2` drives the generated VM#3 straight-line core (`vm3_gen.py`, 302
basic blocks, entry `0x56D33C`, spanning `0x56D33C..0x5734C0`), 88 RK words are
captured at `0x572018`, execution stops at `0x5733A8` with `rcx == 0x5C444BC6`,
and `M_INV_KR6_TEXT` recovers the key.

Static tables come from `r6_text_vm_vreginit.bin` and
`r6_text_vm_ro_10bca0.bin`, `r6_text_vm_ro_148680.bin`, `r6_text_vm_ro_267f80.bin`.

### 9.5 Dispatch plist

`classic/dispatch.py` handles a `subPlaybackDispatch` document (XML or binary
plist): every `songList[].assets[].sinfs[]` entry carries an `id` (1 video,
2 audio, 3 subtitle) and that track's `sinf2`, so one parse yields every track
key at once. Nothing touches media; it reuses the `classic.tracks` derivation,
and the CLI `-j/--jobs` parallelises the entries in a process pool.

## 10. Dependencies and compatibility

- The runtime uses the Python standard library only: `hashlib`, `zlib`,
  `struct`, `plistlib`, `argparse`, `json`, `os`. No shared libraries, no
  subprocesses, no network.
- Python 3.9 and newer; modules use `from __future__ import annotations` to stay
  compatible.
- Pure Python is fast enough for interactive use: a single Classic audio or
  subtitle track derives in seconds, video is slower, and bulk dispatch makes up
  for it with multiple processes.

