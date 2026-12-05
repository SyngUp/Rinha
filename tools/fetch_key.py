#!/usr/bin/env python3
"""Resolve the AES-128 Key and IV of a song or MV through a local wrapper.

Two derivation paths are tried in order:

1. Streaming  - GET /key?adamId&uri returns a contentKey plus the device_id it
   was issued to; rinha.extract turns that pair into (key, iv).
2. Classic    - GET /m3u8?adamId returns per-asset sinf2 blobs; rinha.classic
   derives (key, iv) per track type.

The key URI is not built from the asset id. /m3u8 points at the media
playlist, and its EXT-X-SESSION-KEY line carries the skd URI the store
actually used, so that URI is read instead of guessed.

Usage:
    python tools/fetch_key.py --url URL
    python tools/fetch_key.py --adam-id <ID> --track video --json
    python tools/fetch_key.py --adam-id <ID> --uri skd://HOST/pTRACKID/c6

The wrapper is a local helper process; this script contacts nothing else.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rinha.classic.tracks import derive_track_key_iv  # noqa: E402
from rinha.errors import RinhaError  # noqa: E402
from rinha.extract import extract  # noqa: E402

DEFAULT_WRAPPER = "http://127.0.0.1:12340"
TRACKS = ("audio", "video", "text", "subtitle", "clcp")
PRESHARE_MARK = "/P000000000/"

_DIGITS = re.compile(r"\d{5,}")
_ID_PARAM = re.compile(r"[?&](?:i|id|adamId|adam_id)=(\d{5,})")
_SKD_URI = re.compile(r"skd://[^\s\"\',]+")


def _get_json(base: str, endpoint: str, params: dict, timeout: float) -> dict:
    query = urllib.parse.urlencode(params)
    url = base.rstrip("/") + "/" + endpoint + "?" + query
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8", "replace"))
    if body.get("code") != 0:
        raise RinhaError(endpoint + " returned code=" + str(body.get("code"))
                         + " msg=" + str(body.get("msg")))
    return body.get("data") or {}


def _get_text(url: str, timeout: float) -> str:
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


def parse_adam_id(text: str):
    """Read an asset id from a URL, a query string or a bare number.

    A song URL holds the album id in the path and the song id in a query
    parameter, so parameters win over path segments.
    """
    text = text.strip()
    m = _ID_PARAM.search(text)
    if m:
        return m.group(1)
    if text.isdigit():
        return text
    m = _DIGITS.search(text)
    return m.group(0) if m else None


def _b64(data: str):
    s = "".join(data.split())
    if not s:
        return None
    s = s.translate(str.maketrans("-_", "+/"))
    if "=" not in s:
        rem = len(s) % 4
        if rem == 1:
            return None
        if rem:
            s += "=" * (4 - rem)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def playlist_uris(m3u8_payload: dict, timeout: float):
    """Collect the skd key URIs the media playlist declares.

    /m3u8 hands back the playlist URL, whose EXT-X-SESSION-KEY line already
    names the key URI, so neither the content id nor the key index has to be
    guessed. The preshare URI is dropped: it belongs to the rental bootstrap
    rather than to this asset.
    """
    found = []
    notes = []
    playlist = m3u8_payload.get("m3u8") or ""
    blobs = [json.dumps(m3u8_payload)]
    if playlist:
        try:
            blobs.append(_get_text(playlist, timeout))
        except (urllib.error.URLError, OSError) as exc:
            notes.append("playlist -> " + str(exc))
    for blob in blobs:
        for uri in _SKD_URI.findall(blob):
            if PRESHARE_MARK in uri or uri in found:
                continue
            found.append(uri)
    if not found and not notes:
        notes.append("playlist -> no skd key URI")
    return found, notes


def resolve_uris(base, adam_id, explicit, timeout):
    """Return the key URIs to request.

    An explicit --uri wins outright. Otherwise the URI comes from the media
    playlist that /m3u8 reports, so no id or index is invented.
    """
    if explicit:
        return list(explicit), []
    try:
        payload = _get_json(base, "m3u8", {"adamId": adam_id}, timeout)
    except (RinhaError, urllib.error.URLError, OSError) as exc:
        return [], ["/m3u8 -> " + str(exc)]
    return playlist_uris(payload, timeout)


def streaming(base, adam_id, uris, device_id, key1, timeout):
    """contentKey -> (key, iv) through rinha.extract."""
    out = []
    notes = []
    for uri in uris:
        try:
            data = _get_json(base, "key", {"adamId": adam_id, "uri": uri}, timeout)
        except (RinhaError, urllib.error.URLError, OSError) as exc:
            notes.append("/key " + uri + " -> " + str(exc))
            continue
        content_key = data.get("contentKey") or ""
        if not content_key:
            notes.append("/key " + uri + " -> empty contentKey")
            continue
        ident = device_id or data.get("device_id")
        try:
            res = extract(content_key, device_id=ident, key1=key1)
        except RinhaError as exc:
            notes.append("extract " + uri + " -> " + str(exc))
            continue
        out.append({
            "source": "streaming",
            "keyUri": uri,
            "skdUri": res.skd_uri,
            "deviceId": ident,
            "variant": res.variant,
            "kind": res.kind,
            "sel": res.sel,
            "verified": res.verified,
            "key": res.key_hex,
            "iv": res.iv_hex,
        })
        if res.verified:
            break
    return out, notes


def classic(base, adam_id, track, timeout):
    """per-asset sinf2 -> (key, iv) through rinha.classic."""
    out = []
    notes = []
    try:
        data = _get_json(base, "m3u8", {"adamId": adam_id}, timeout)
    except (RinhaError, urllib.error.URLError, OSError) as exc:
        return out, ["/m3u8 -> " + str(exc)]
    assets = data.get("assets") or []
    if not assets:
        notes.append("/m3u8 -> no per-asset sinf2 for this id")
    for idx, asset in enumerate(assets):
        for sinf in asset.get("sinfs") or []:
            blob = _b64(sinf.get("sinf2") or "")
            if not blob:
                notes.append("asset " + str(idx) + " sinf " + str(sinf.get("id"))
                             + " -> undecodable sinf2")
                continue
            try:
                key, iv, steps = derive_track_key_iv(blob, track)
            except RinhaError as exc:
                notes.append("asset " + str(idx) + " derive -> " + str(exc))
                continue
            out.append({
                "source": "classic",
                "asset": idx,
                "sinfId": sinf.get("id"),
                "sinf2Len": len(blob),
                "track": track,
                "steps": steps,
                "key": key.hex(),
                "iv": iv.hex(),
            })
    return out, notes


def render(rows, notes, adam_id, track, verbose):
    lines = ["adamId  " + adam_id, "track   " + track]
    if not rows:
        lines += ["", "no key material obtained"]
    for row in rows:
        lines.append("")
        head = row["source"]
        if head == "classic":
            head += " asset=" + str(row.get("asset")) + " sinf=" + str(row.get("sinfId"))
            head += " len=" + str(row.get("sinf2Len"))
        elif head == "streaming":
            head += " kind=" + str(row.get("kind")) + " variant=" + str(row.get("variant"))
            head += " sel=" + str(row.get("sel"))
        lines.append(head)
        lines.append("  key  " + row["key"])
        lines.append("  iv   " + (row["iv"] or "-"))
        if row["source"] == "streaming":
            lines.append("  uri  " + str(row.get("keyUri")))
            if row.get("skdUri"):
                lines.append("  skd  " + row["skdUri"])
            lines.append("  dev  " + str(row.get("deviceId")))
    if verbose:
        for note in notes:
            lines.append("  ! " + note)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="fetch_key.py",
        description="Resolve the AES-128 Key and IV of a song or MV.",
    )
    parser.add_argument("--url", default=None, help="song or MV page URL")
    parser.add_argument("--adam-id", default=None, help="numeric asset id")
    parser.add_argument("--wrapper", default=DEFAULT_WRAPPER,
                        help="wrapper base URL (default " + DEFAULT_WRAPPER + ")")
    parser.add_argument("--uri", action="append", default=[],
                        help="skd key URI to use (repeatable, skips /m3u8)")
    parser.add_argument("--track", default="audio", choices=TRACKS,
                        help="track type for the Classic path")
    parser.add_argument("--device-id", default=None,
                        help="override the device_id returned by /key")
    parser.add_argument("--key1", default=None, help="16-byte hex KEY1 override")
    parser.add_argument("--timeout", type=float, default=30.0,
                        help="per-request timeout in seconds")
    parser.add_argument("--skip-streaming", action="store_true",
                        help="do not call /key")
    parser.add_argument("--skip-classic", action="store_true",
                        help="do not call /m3u8")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--verbose", action="store_true",
                        help="show per-attempt notes")
    args = parser.parse_args(argv)

    raw = args.adam_id or args.url
    if not raw:
        parser.error("one of --url or --adam-id is required")
    adam_id = parse_adam_id(raw)
    if not adam_id:
        print("cannot read an asset id from: " + raw, file=sys.stderr)
        return 2

    rows = []
    notes = []
    if not args.skip_streaming:
        uris, why = resolve_uris(args.wrapper, adam_id, args.uri, args.timeout)
        notes += why
        found, why = streaming(args.wrapper, adam_id, uris,
                               args.device_id, args.key1, args.timeout)
        rows += found
        notes += why
    if not args.skip_classic:
        found, why = classic(args.wrapper, adam_id, args.track, args.timeout)
        rows += found
        notes += why

    if args.json:
        payload = {"adamId": adam_id, "track": args.track,
                   "results": rows, "notes": notes}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(render(rows, notes, adam_id, args.track, args.verbose))
    return 0 if rows else 1


if __name__ == "__main__":
    raise SystemExit(main())
