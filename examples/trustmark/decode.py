#!/usr/bin/env python3
"""Reads a TrustMark watermark: a ProvenancePath watermark decoder.

    decode.py IMAGE [--model Q|C|P]

Prints one JSON line, the last line on stdout:
    {"alg": "com.adobe.trustmark.Q", "found": true, "value": "2*0110…"}
or {"alg": "com.adobe.trustmark.Q", "found": false}. The value is written the
way Adobe's C2PA example records it in a c2pa.soft-binding assertion: the
schema number, "*", then the payload bits. TrustMark gives no confidence score.
Exits 2 when the image cannot be read. The model variant can also be set with
TRUSTMARK_MODEL.
"""
import argparse
import json
import sys

import tmplugin


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("image")
    p.add_argument("--model", choices=tmplugin.MODELS, default=tmplugin.default_model())
    args = p.parse_args()
    tm = tmplugin.load(args.model)
    try:
        found, value, _ = tmplugin.decode(tm, args.image)
    except (OSError, ValueError) as e:
        print(f"decode.py: cannot read {args.image}: {e}", file=sys.stderr)
        return 2
    out = {"alg": tmplugin.alg_for(args.model), "found": found}
    if found:
        out["value"] = value
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
