# rinha

Derive the AES-128-CBC key and IV of a track from its `contentKey` blob and the
identity of the device the key was issued to.

- Pure Python, no third-party dependencies, no network access, no subprocesses
  (the optional `tools/decrypt*.py` helpers are the only exception).
- Python 3.9 or newer.
- MIT licensed.

## Install

```bash
python3 -m pip install .
```

## Usage

```bash
rinha prefetch                       # key/IV for prefetch (P000000000) segments
rinha extract <contentKey> -d <device_id> -a <key1_salt>
rinha extract <contentKey> -d <device_id> -a <key1_salt> --json
rinha decrypt in.bin out.bin -k <contentKey> -d <device_id> -a <key1_salt>
rinha decrypt in.bin out.bin --prefetch
rinha classic key sinf2.der --track audio
rinha classic key sinf2.der --track video --json
rinha classic key sinf2.der --track text --json
```

`<contentKey>` accepts a file path, a base64 or hex string, a JSON file, or `-`
for stdin. Device identity is never defaulted: `-d` / `-a` describe the device
the content key was issued to, and the command fails with `IdentityError` when
either is missing. `--cert` takes a client certificate and reads the 20-byte
payload from it; `--cert-oid` takes that payload directly; `--key1` skips the
identity step when the intermediate key is already known.

Typical `rinha extract` output:

```text
kind    : content
key     : <32 hex characters>
iv      : <32 hex characters>
variant : compact
verified: True
skd_uri : skd://itunes.apple.com/<store id>/<track>
sel     : 5
```

## Python API

```python
from rinha import extract

res = extract(blob, device_id=device_id, key1_salt=key1_salt)
print(res.key_hex, res.iv_hex, res.kind, res.skd_uri, res.sel, res.verified)
```

`extract()` returns a `KeyResult` with `key`, `iv`, `kind` (`content` or
`prefetch`), `skd_uri`, `sel`, `variant` and `verified`, plus the `key_hex`,
`iv_hex` and `to_dict()` helpers.

## Classic tracks

Older tracks ship a `sinf2.der` instead of a `contentKey`. `rinha classic key`
accepts a `sinf2.der` file path, a base64/hex string (with optional `base64:`
prefix, whitespace, or URL-safe alphabet), or `-` to read raw DER or base64/hex
from stdin, and derives the track's AES-128 key and IV:

```bash
rinha classic key sinf2.der --track audio
rinha classic key sinf2.der --track video --json
rinha classic key sinf2.der --track text --json
rinha classic key "$SINF2_B64" --track text
echo "$SINF2_B64" | rinha classic key - --track text
A `subPlaybackDispatch` plist (the per-song dispatch document, XML or binary)
is accepted as well: every asset and every track it lists is derived in one
run, and `--track` narrows the selection.

```bash
rinha classic key subPlaybackDispatch.xml
rinha classic key subPlaybackDispatch.xml --track text --json
```

```json
{"songs": [{"songId": 1270807605,
            "assets": [{"flavor": "SDMV", "file_size": 53929534,
                        "tracks": [{"id": 1, "track": "video", "key": "...", "iv": "..."},
                                   {"id": 2, "track": "audio", "key": "...", "iv": "..."},
                                   {"id": 3, "track": "text",  "key": "...", "iv": "..."}]}]}]}
```

Track ids map as 1 = video, 2 = audio, 3 = text. An entry that cannot be
derived carries an `error` field instead of `key`/`iv`.

```

```python
from rinha.classic import derive_track_key_iv

key, iv, steps = derive_track_key_iv(sinf2_bytes, "audio")
```

The audio path emulates the whole-machine x86 routine that expands the
`05000002` block of sinf2 into 88 round-key words, then decodes those words
back into the AES-128 key. The video path runs the bytecode VM that produces a
320-byte `d98` buffer, recovers the unknown 8x8 GF(2) byte matrix from the AES
key-schedule boundary conditions, and reads the key out of the reconstructed
round keys. The text/subtitle path (`--track text`, aliases `subtitle`/
`clcp`, track type `0x23`) runs the generated straight-line core of VM #3
to capture 88 round-key words and decodes them with `M_INV_KR6_TEXT` (only
full 16-byte blocks per sample are AES-128-CBC encrypted; trailing bytes and
samples shorter than 16 bytes remain plaintext). All three paths take the IV
from the `04 10` OCTET STRING in sinf2.

Classic support uses static binary tables under `rinha/data` and is imported
lazily, so `import rinha` and `import rinha.classic` stay light.
## Layout

```text
rinha/contentkey.py    contentKey parsing and size checks
rinha/prf.py           two-stage device-identity PRF
rinha/unwrap.py        identity validation, KEY1 derivation, key unwrapping
rinha/kernel.py        integer kernel: unwrapped material -> AES key
rinha/constants.py     fixed constants and the selector byte map
rinha/aes.py           pure Python AES-128
rinha/extract.py       orchestration and KeyResult
rinha/cli.py           command line interface
rinha/classic/         Classic (sinf/sinf2) track key derivation
rinha/data/tables.zlib packed lookup tables used by the kernel
rinha/data/r5_*        x86 instruction IR and data image for the audio VM
rinha/data/r54_*       bytecode, rodata and register init for the video VM
rinha/data/r6_text_*   rodata tables and register init for the text/subtitle VM #3
tools/decrypt.py       standalone fMP4 SAMPLE-AES sample decryptor
tools/decrypt_classic.py  standalone Classic track decryptor
```

`tools/decrypt.py` decrypts a fragmented MP4 whose samples use SAMPLE-AES /
cbcs: every whole 16-byte block is decrypted per sample, a trailing partial
block stays plaintext, and the `enca` sample entry is rewritten to `alac`.
The script takes the derived 32-hex AES key via `--content-key` and needs
`openssl` on `PATH`.

`tools/decrypt_classic.py` does the same for Classic tracks: every audio
sample is one AES-128-CBC run, video samples decrypt 32 bytes out of every
512-byte stride starting at offset 16, and `enca`/`encv`/`sinf` are renamed to
`mp4a`/`avc1`/`free`. It takes `--audio-key`/`--audio-iv` (plus the video pair)
or a `--keys-json` file, and picks whichever AES backend is installed.

## Errors

| Message | Cause | Fix |
| --- | --- | --- |
| `IdentityError: device identity required` | `-d` or `-a` missing | pass both |
| `IdentityError: key1_salt must be 8 bytes` | wrong length | 16 hex characters |
| `ContentKeyError` | bad magic or length | `00 05` prefix, 452 or 468 bytes |
| `UnwrapError` | structure check failed | identity mismatch or truncated input |
| warning, `verified: False` | 468-byte prefetch form not unwrappable with this identity | expected fallback to the prefetch constants |
| `ValueError: no 04 10 IV block found in sinf2` | sinf2.der is truncated or not a sinf2 file | re-extract the track metadata |

## Build

```bash
python3 -m pip install build
python3 -m build          # writes the wheel and sdist into dist/
```

## Documentation

- `docs/ARCHITECTURE.zh-CN.md` - module map and data flow (Chinese)
- `README.zh-CN.md` - Chinese translation of this file

## Privacy

The package collects nothing, opens no sockets, writes no logs and ships no
device identity: both identity values must be supplied by the caller, and
missing values raise `IdentityError` instead of falling back to a built-in one.
Keys and IVs printed by the tool are secrets; treat them as such.

## License

MIT. See `LICENSE`.
