# rinha

Derive the AES-128-CBC key and IV of a track from its `contentKey` blob and the
identity of the device the key was issued to.

- Pure Python, no third-party dependencies, no network access, no subprocesses
  (the optional `tools/decrypt.py` helper is the one exception).
- Python 3.9 or newer.
- MIT licensed.

## Install

```bash
python3 -m pip install .
# or
python3 -m pip install dist/rinha-1.0.0-py3-none-any.whl
```

## Usage

```bash
rinha prefetch                       # key/IV for prefetch (P000000000) segments
rinha extract <contentKey> -d <device_id> -a <android_id>
rinha extract <contentKey> -d <device_id> -a <android_id> --json
rinha decrypt in.bin out.bin -k <contentKey> -d <device_id> -a <android_id>
rinha decrypt in.bin out.bin --prefetch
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

res = extract(blob, device_id=device_id, android_id=android_id)
print(res.key_hex, res.iv_hex, res.kind, res.skd_uri, res.sel, res.verified)
```

`extract()` returns a `KeyResult` with `key`, `iv`, `kind` (`content` or
`prefetch`), `skd_uri`, `sel`, `variant` and `verified`, plus the `key_hex`,
`iv_hex` and `to_dict()` helpers.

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
rinha/data/tables.zlib packed lookup tables used by the kernel
tools/decrypt.py       standalone fMP4 SAMPLE-AES sample decryptor
```

`tools/decrypt.py` decrypts a fragmented MP4 whose samples use SAMPLE-AES /
cbcs: every whole 16-byte block is decrypted per sample, a trailing partial
block stays plaintext, and the `enca` sample entry is rewritten to `alac`.
The script takes the derived 32-hex AES key via `--content-key` and needs
`openssl` on `PATH`.

## Errors

| Message | Cause | Fix |
| --- | --- | --- |
| `IdentityError: device identity required` | `-d` or `-a` missing | pass both |
| `IdentityError: android_id must be 8 bytes` | wrong length | 16 hex characters |
| `ContentKeyError` | bad magic or length | `00 05` prefix, 452 or 468 bytes |
| `UnwrapError` | structure check failed | identity mismatch or truncated input |
| warning, `verified: False` | 468-byte prefetch form not unwrappable with this identity | expected fallback to the prefetch constants |

## Build

```bash
python3 -m pip install build
python3 -m build          # dist/rinha-1.0.0-py3-none-any.whl and .tar.gz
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
