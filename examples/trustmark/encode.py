#!/usr/bin/env python3
"""Embeds a TrustMark watermark: a ProvenancePath watermark encoder, for making test files.

    encode.py INPUT OUTPUT [VALUE] [--model Q|C|P]

VALUE is "<schema>*<bits>" as Adobe's C2PA example records it (schema 2,
BCH_4, carries 68 bits), or the bits alone for schema 2. Without one, a random
identifier is made, as in that example. The output's format follows its
extension; JPEG is written at quality 95, WebP and AVIF at 90, and EXIF, ICC
profile, DPI and alpha are kept. Prints one JSON line, the last line on stdout:
    {"alg": "com.adobe.trustmark.Q", "value": "2*0110…"}
"""
import argparse
import json
import secrets
import sys

import tmplugin

QUALITY = {"JPEG": 95, "WEBP": 90, "AVIF": 90}


def parse_value(value):
    schema, _, bits = value.rpartition("*")
    schema = int(schema) if schema else tmplugin.DEFAULT_SCHEMA
    if schema not in (0, 1, 2, 3) or not bits or set(bits) - {"0", "1"}:
        sys.exit(f"encode.py: VALUE must be <schema 0-3>*<bits>, such as 2*0110…: {value}")
    return schema, bits


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("value", nargs="?")
    p.add_argument("--model", choices=tmplugin.MODELS, default=tmplugin.default_model())
    args = p.parse_args()
    schema, bits = parse_value(args.value) if args.value else (tmplugin.DEFAULT_SCHEMA, None)
    tm = tmplugin.load(args.model, schema)
    capacity = tm.schemaCapacity()
    if bits is None:
        bits = "".join(secrets.choice("01") for _ in range(capacity))
    elif len(bits) != capacity:
        sys.exit(f"encode.py: schema {schema} carries {capacity} bits, and the value has {len(bits)}")
    try:
        original, rgb, alpha = tmplugin.open_rgb(args.input)
    except (OSError, ValueError) as e:
        print(f"encode.py: cannot read {args.input}: {e}", file=sys.stderr)
        return 2
    import contextlib
    from PIL import Image

    with contextlib.redirect_stdout(sys.stderr):
        marked = tm.encode(rgb, bits, MODE="binary")
    if alpha is not None:
        marked.putalpha(alpha)
    fmt = Image.registered_extensions().get("." + args.output.rsplit(".", 1)[-1].lower())
    params = {k: v for k, v in (("exif", original.info.get("exif")), ("icc_profile", original.info.get("icc_profile")), ("dpi", original.info.get("dpi"))) if v is not None}
    if fmt in QUALITY:
        params["quality"] = QUALITY[fmt]
    marked.save(args.output, format=fmt, **params)
    print(json.dumps({"alg": tmplugin.alg_for(args.model), "value": f"{schema}*{bits}"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
