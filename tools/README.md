# tools

Scripts shipped with the repository; none of them are installed by `pip install rinha`.
Run them with `python3` from the repository root. Each script puts the repository root
on `sys.path`, so no install step is needed.

中文版见 [README.zh-CN.md](README.zh-CN.md)。

| Script | Purpose |
| --- | --- |
| `decrypt.py` | decrypt a fragmented MP4 whose samples use SAMPLE-AES/cbcs |
| `decrypt_classic.py` | decrypt Classic tracks (audio, video, subtitle) |
| `fetch_key.py` | fetch a contentKey or sinf2 from a local helper service and print Key/IV |

## decrypt.py

Decrypts a fragmented MP4 whose samples use SAMPLE-AES/cbcs. Requires `openssl` on `PATH`.

```bash
python3 tools/decrypt.py in.mp4 out.mp4 --content-key HEX [--prefetch-key HEX]
```

| Option | Meaning |
| --- | --- |
| `in.mp4` `out.mp4` | input and output file, positional, both required |
| `--content-key HEX` | 32-hex-character track key, required |
| `--prefetch-key HEX` | key used for prefetch segments (`P000000000/s1/e1`), has a built-in default |

Derive the track key with `rinha extract` first:

```bash
python3 -m rinha extract <contentKey> -d <device-id>
```

How samples are handled: every sample is decrypted on its own with AES-128-CBC, using the
`default_constant_IV` from the `tenc` box; only whole 16-byte blocks are touched, so a
trailing partial block stays plaintext; in the output the `enca` sample entry is renamed to
`alac` and the `sinf` encryption metadata is removed.

## decrypt_classic.py

Decrypts a Classic track file. Keys come either from the command line or from a JSON file.

```bash
# keys on the command line
python3 tools/decrypt_classic.py in.m4v out.m4v \
    --audio-key HEX --audio-iv HEX --video-key HEX --video-iv HEX \
    [--text-key HEX --text-iv HEX]

# keys from JSON
python3 tools/decrypt_classic.py in.m4v out.m4v --keys-json keys.json
```

| Option | Meaning |
| --- | --- |
| `in.m4v` `out.m4v` | input and output file, positional, both required |
| `--audio-key` `--audio-iv` | audio track key and IV |
| `--video-key` `--video-iv` | video track key and IV |
| `--text-key` `--text-iv` | subtitle (clcp) track key and IV |
| `--keys-json` | JSON file holding `tracks.audio` / `tracks.video` / `tracks.text` |
| `--tracks` | `both` (default, audio+video), `audio`, `video`, `text`, `all` (audio+video+subtitle) |
| `--keep-boxes` | leave sample-entry and `sinf` boxes untouched |

Shape of `--keys-json` (`subtitle` is an alias for `text`):

```json
{
  "tracks": {
    "audio": { "key": "...", "iv": "..." },
    "video": { "key": "...", "iv": "..." },
    "text":  { "key": "...", "iv": "..." }
  }
}
```

`rinha.classic.derive_track_key_iv` derives those keys from sinf2; this script only applies
them. After decryption `enca`/`encv`/`sinf` become `mp4a`/`avc1`/`free`, while the subtitle
sample entry `p608` keeps its name and only its inner `sinf` becomes `free`, so players
decode the tracks as plaintext.

The AES backend is picked by availability: pycryptodome, then cryptography, then
`rinha.aes` (pure Python, dependency free but slow).

## fetch_key.py

Fetches the contentKey or the sinf2 blobs of one item from a local helper service and prints
Key/IV. The script talks to that service only and contacts nothing else.

```bash
python3 tools/fetch_key.py --url '<item page URL>'
python3 tools/fetch_key.py --adam-id <ID> --track video --json
python3 tools/fetch_key.py --adam-id <ID> --uri skd://HOST/pTRACKID/c6
```

| Option | Meaning |
| --- | --- |
| `--url` | item page URL, the asset id is parsed from it |
| `--adam-id` | numeric asset id, an alternative to `--url` |
| `--wrapper` | helper service address, default `http://127.0.0.1:12340` |
| `--uri` | explicit `skd://` key URI, repeatable, skips `/m3u8` when given |
| `--track` | track type for the Classic path: `audio` (default), `video`, `text`, `subtitle`, `clcp` |
| `--device-id` | override the device_id returned by `/key` |
| `--key1` | override the 16-byte KEY1 (hex) |
| `--timeout` | per-request timeout in seconds, default 30 |
| `--skip-streaming` | do not call `/key` |
| `--skip-classic` | do not call `/m3u8` |
| `--json` | emit JSON |
| `--verbose` | show per-attempt notes |

Flow: it fetches the media playlist that `/m3u8` points at, reads the `skd://` key URI the
item actually uses from the `EXT-X-SESSION-KEY` line, sends that URI to `/key`, and runs
`rinha.extract` on the returned contentKey to print Key/IV. The track named by `--track`
additionally goes through the per-asset sinf2 blobs in the same `/m3u8` response, derived by
`rinha.classic`.

Text output:

```text
adamId  1234567890
track   audio

streaming kind=content variant=compact sel=7
  key  <32 hex chars>
  iv   <32 hex chars>
  uri  skd://HOST/pCONTENTID/cN
  skd  skd://HOST/pCONTENTID/cN
  dev  <device id>

classic asset=0 sinf=1 len=2674
  key  <32 hex chars>
  iv   <32 hex chars>
```

`--json` emits `{adamId, track, results: [...], notes: [...]}`. Each `results` entry has a
`source` of `streaming` or `classic`; streaming entries carry `keyUri`/`skdUri`/`deviceId`/
`variant`/`kind`/`sel`/`verified`/`key`/`iv`, classic entries carry `asset`/`sinfId`/
`sinf2Len`/`track`/`steps`/`key`/`iv`.

Exit codes: `0` at least one result, `1` no result, `2` the asset id could not be parsed.
