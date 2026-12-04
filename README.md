# rinha

Derive the AES-128-CBC key and IV of a media track from the `contentKey` blob it
ships with and the identity of the device the key was issued to. Tracks that
carry a `sinf2.der` instead of a contentKey are covered as well.

- Pure Python, standard library only, no third-party dependencies.
- No network access, no subprocesses, no logging.
- Python 3.9 or newer. MIT license.

## Install

```bash
python3 -m pip install .
```

A prebuilt wheel and sdist sit in `dist/`; verify them against `dist/SHA256SUMS`.

## Quick start

```bash
rinha prefetch                            # key/IV of the prefetch segments
rinha extract key.ck -d <device_id>       # per-track key and IV
rinha extract key.ck -d <device_id> --json
rinha decrypt in.bin out.bin -k key.ck -d <device_id>
rinha classic key sinf2.der --track audio
```

## Commands

| Command | Purpose |
| --- | --- |
| `rinha extract` | parse a contentKey, unwrap it, print the AES-128 key and IV |
| `rinha prefetch` | print the built-in key and IV used by prefetch segments |
| `rinha decrypt` | decrypt a 16-byte aligned sample with the derived key and IV |
| `rinha classic key` | derive key and IV from a `sinf2.der` or a dispatch plist |

### `rinha extract <contentKey>`

| Option | Meaning |
| --- | --- |
| `-d`, `--device-id` | `device_infos[8]` string of the source device (8..80 bytes), required |
| `--cert` | client certificate (DER); the 20-byte extension payload is read from it |
| `--cert-oid` | that 20-byte payload as hex, overrides `--cert` |
| `--key1` | 16-byte hex KEY1, skips the identity step entirely |
| `--no-strict` | skip the TLV structure check on the unwrapped payload |
| `--json` | JSON output |

`<contentKey>` accepts a file path, a base64 or hex string, a JSON file that
carries the key under `data.contentKey`, or `-` for stdin.

The KEY1 salt is a build-time constant of the client, so it is not an option:
only the device id, and optionally the certificate payload, is needed.

### Output

```text
kind    : content
key     : <32 hex characters>
iv      : <32 hex characters>
variant : compact
verified: True
skd_uri : skd://<host>/<store id>/<track>
sel     : 5
```

`kind` is `content` for a normal 452-byte key and `prefetch` for the 468-byte
prefetch form. `verified: False` means the payload could not be unwrapped with
the supplied identity and the built-in prefetch constants were returned instead;
a warning is printed to stderr.

## Python API

```python
from rinha import extract

res = extract(blob, device_id=device_id)
print(res.key_hex, res.iv_hex, res.kind, res.skd_uri, res.sel, res.verified)
```

| Field | Meaning |
| --- | --- |
| `key`, `key_hex` | 16-byte AES-128 key and its hex form |
| `iv`, `iv_hex` | 16-byte CBC IV and its hex form |
| `kind` | `content` or `prefetch` |
| `skd_uri` | key URI carried by the payload |
| `sel` | selector returned by the integer kernel, `None` for prefetch |
| `variant` | wrapper variant of the contentKey |
| `verified` | whether unwrapping and the structure checks passed |
| `to_dict()` | all of the above as a dict |

Lower level pieces: `ContentKey.parse()`, `DeviceIdentity.load()`,
`derive_key1()`, `unwrap_content_key()`, `extract_cert_oid()` and
`prefetch_key_iv()`.

## Classic tracks

Older tracks ship a `sinf2.der` instead of a contentKey:

```bash
rinha classic key sinf2.der --track audio
rinha classic key sinf2.der --track video --json
rinha classic key sinf2.der --track text --json
rinha classic key "$SINF2_B64" --track text
echo "$SINF2_B64" | rinha classic key - --track text
```

`--track` takes `audio`, `video` or `text` (aliases `subtitle` and `clcp`). The
input can be a file path, a base64 or hex string, stdin, or a
`subPlaybackDispatch` plist in XML or binary form. With a plist every asset and
track it lists is derived in one run; `-j/--jobs` parallelises the work with
worker processes and `--progress` reports per-track progress on stderr.

```json
{"songs": [{"songId": 1270807605,
            "assets": [{"flavor": "SDMV", "file_size": 53929534,
                        "tracks": [{"id": 1, "track": "video", "key": "...", "iv": "..."},
                                   {"id": 2, "track": "audio", "key": "...", "iv": "..."},
                                   {"id": 3, "track": "text",  "key": "...", "iv": "..."}]}]}]}
```

Track ids map as 1 = video, 2 = audio, 3 = text. An entry that cannot be derived
carries an `error` field instead of `key` and `iv`.

```python
from rinha.classic import derive_track_key_iv

key, iv, steps = derive_track_key_iv(sinf2_bytes, "audio")
```

Audio and subtitle tracks run generated straight-line cores of the client VMs;
video tracks run a bytecode VM and recover the key from the AES key schedule.
See `docs/ARCHITECTURE.zh-CN.md` for the derivation details.

## Helper scripts

| Script | Purpose |
| --- | --- |
| `tools/decrypt.py` | decrypt a fragmented MP4 whose samples use SAMPLE-AES/cbcs; needs `--content-key` and `openssl` on `PATH` |
| `tools/decrypt_classic.py` | decrypt a Classic track file with `--audio-key`/`--audio-iv`, the video pair, or `--keys-json` |
| `tools/bench_classic.py` | benchmark audio and text VM derivation |
| `tools/bench_dispatch.py` | benchmark and cross-check dispatch derivation |
| `tools/verify_classic_text.py` | verify a decrypted subtitle track against a reference file |

The scripts are not part of the installed package.

## Errors

| Message | Cause | Fix |
| --- | --- | --- |
| `IdentityError: device identity required` | no `-d` | pass `-d` |
| `ContentKeyError` | bad magic or length | `00 05` prefix, 452 or 468 bytes |
| `UnwrapError` | structure check failed | wrong identity or truncated input |
| warning and `verified: False` | 468-byte prefetch form not unwrappable with this identity | expected fallback to the prefetch constants |
| `ValueError: no 04 10 IV block found in sinf2` | truncated or non-sinf2 input | re-extract the track metadata |

## Build

```bash
python3 -m pip install build
python3 -m build
```

## Documentation

- `docs/ARCHITECTURE.md` - module map, data flow and derivation details
- `docs/ARCHITECTURE.zh-CN.md` - Chinese version of the same document
- `README.zh-CN.md` - Chinese version of this file

## Privacy

The package collects nothing, opens no sockets, writes no logs and ships no
device identity: `-d` / `device_id` must be supplied by the caller, and a missing
value raises `IdentityError` instead of falling back to a built-in one. Keys and
IVs printed by the tool are secrets; treat them as such.

## License

MIT. See `LICENSE`.

