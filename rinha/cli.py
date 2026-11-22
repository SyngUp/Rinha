"""Command-line interface for Rinha."""

from __future__ import annotations

import argparse
import json
import sys

from . import aes
from .errors import RinhaError
from .extract import extract, prefetch_key_iv

__all__ = ["main"]

_SUBCOMMANDS = {"extract", "prefetch", "decrypt"}


def _add_identity_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-d",
        "--device-id",
        default=None,
        help="device_infos[8] string of the source device (8..80 bytes)",
    )
    parser.add_argument(
        "-a",
        "--android-id",
        default=None,
        help="8-byte Android ID of the source device (16 hex characters)",
    )
    parser.add_argument(
        "--cert",
        default=None,
        help="FairPlay leaf certificate path (DER)",
    )
    parser.add_argument(
        "--cert-oid",
        default=None,
        help="20-byte hex FairPlay certificate OID payload (overrides --cert)",
    )
    parser.add_argument(
        "--key1",
        default=None,
        help="16-byte hex KEY1 (bypasses device-id / android-id / cert derivation)",
    )
    parser.add_argument(
        "--no-strict",
        action="store_true",
        help="skip TLV structure validation on unwrapped payload",
    )


def _read_ck_arg(arg: str):
    if arg == "-":
        return sys.stdin.buffer.read()
    return arg


def _cmd_extract(args: argparse.Namespace) -> int:
    res = extract(
        _read_ck_arg(args.content_key),
        device_id=args.device_id,
        android_id=args.android_id,
        cert_part2=args.cert_oid,
        cert_path=args.cert,
        key1=args.key1,
        strict=not args.no_strict,
    )
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(f"kind    : {res.kind}")
        print(f"key     : {res.key_hex}")
        print(f"iv      : {res.iv_hex}")
        print(f"variant : {res.variant}")
        print(f"verified: {res.verified}")
        if res.skd_uri:
            print(f"skd_uri : {res.skd_uri}")
        if res.sel is not None:
            print(f"sel     : {res.sel}")
        if not res.verified:
            print(
                "warning : payload could not be unwrapped with this identity; "
                "returning the prefetch placeholder constants instead",
                file=sys.stderr,
            )
    return 0


def _cmd_prefetch(args: argparse.Namespace) -> int:
    res = prefetch_key_iv()
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(f"kind    : {res.kind}")
        print(f"key     : {res.key_hex}")
        print(f"iv      : {res.iv_hex}")
        print(f"skd_uri : {res.skd_uri}")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    if args.prefetch:
        res = prefetch_key_iv()
    else:
        if not args.content_key:
            raise RinhaError("decrypt requires -k/--content-key or --prefetch")
        res = extract(
            _read_ck_arg(args.content_key),
            device_id=args.device_id,
            android_id=args.android_id,
            cert_part2=args.cert_oid,
            cert_path=args.cert,
            key1=args.key1,
            strict=not args.no_strict,
        )

    with open(args.input, "rb") as fh:
        ct = fh.read()
    if len(ct) % 16 != 0:
        raise RinhaError(f"ciphertext length must be a multiple of 16 bytes, got {len(ct)}")
    pt = aes.cbc_decrypt(res.key, res.iv, ct)
    if args.output == "-":
        sys.stdout.buffer.write(pt)
    else:
        with open(args.output, "wb") as fh:
            fh.write(pt)
        print(
            f"decrypted {len(pt)} bytes -> {args.output} "
            f"(key={res.key_hex} iv={res.iv_hex})",
            file=sys.stderr,
        )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rinha",
        description=(
            "Extract standard AES-128-CBC key and IV directly from an Apple "
            "Music contentKey and device identity."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ext = sub.add_parser(
        "extract",
        help="extract AES-128 key and IV from a contentKey",
    )
    p_ext.add_argument(
        "content_key",
        help="contentKey file path, base64/hex string, JSON file, or '-' for stdin",
    )
    _add_identity_args(p_ext)
    p_ext.add_argument("--json", action="store_true", help="output JSON")
    p_ext.set_defaults(func=_cmd_extract)

    p_pre = sub.add_parser(
        "prefetch",
        help="print the default AES-128 key and IV for prefetchKey segments",
    )
    p_pre.add_argument("--json", action="store_true", help="output JSON")
    p_pre.set_defaults(func=_cmd_prefetch)

    p_dec = sub.add_parser(
        "decrypt",
        help="decrypt a 16-byte aligned sample using standard AES-128-CBC",
    )
    p_dec.add_argument("input", help="ciphertext file path")
    p_dec.add_argument("output", help="output file path (or '-' for stdout)")
    p_dec.add_argument(
        "-k",
        "--content-key",
        default=None,
        help="contentKey path/base64/hex (omit when using --prefetch)",
    )
    p_dec.add_argument(
        "--prefetch",
        action="store_true",
        help="use the default prefetchKey AES-128 key and IV",
    )
    _add_identity_args(p_dec)
    p_dec.set_defaults(func=_cmd_decrypt)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] not in _SUBCOMMANDS and not raw_argv[0].startswith("-"):
        raw_argv = ["extract", *raw_argv]

    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    try:
        return int(args.func(args))
    except RinhaError as exc:
        print(f"rinha: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
