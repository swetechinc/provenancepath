#!/usr/bin/env python3
"""Sums up a TrustMark run: what each step did to the watermark, and how often
TrustMark reports a watermark in images that have none (false positives).

    measure.py --report out/trustmark/report.json --unmarked DIR [--unmarked DIR]...
               [--json out/trustmark/measure.json] [--model Q|C|P]

--report is ProvenancePath's JSON report of examples/trustmark/provenancepath.yml.
Every image under each --unmarked folder (JPEG, PNG, WebP, AVIF, TIFF, GIF) is
decoded with the model loaded once. Prints a markdown summary on stdout and
writes the details as JSON.
"""
import argparse
import json
import os
import sys
import time

import tmplugin

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".avif", ".tif", ".tiff", ".gif", ".heic"}


def images_under(folders):
    for folder in folders:
        if not os.path.isdir(folder):
            print(f"measure.py: {folder} is not a folder; left out", file=sys.stderr)
            continue
        for root, _, files in os.walk(folder):
            for f in sorted(files):
                if os.path.splitext(f)[1].lower() in IMAGE_EXT:
                    yield os.path.join(root, f)


def false_positives(tm, folders):
    rows = []
    for path in images_under(folders):
        try:
            found, value, schema = tmplugin.decode(tm, path)
            rows.append({"file": path, "found": found, **({"value": value} if found else {})})
        except Exception as e:  # an image Pillow can't open is counted apart, not as a negative
            rows.append({"file": path, "error": f"{type(e).__name__}: {e}"})
    return rows


def pipeline_rows(report):
    """One row per pipeline: its steps, and the watermark status of each input after the last step."""
    by_pipeline = {}
    inputs = set()
    for case in report.get("cases", []):
        steps = case.get("steps") or []
        last = steps[-1] if steps else None
        wm = (last or {}).get("watermark")
        orig = (case.get("original") or {}).get("watermark")
        if wm is None and orig is None:
            continue
        name = case["pipeline"]
        row = by_pipeline.setdefault(name, {"steps": " → ".join(f"{s['step']} ({s['adapter']})" for s in steps), "cells": {}})
        if case.get("error") and not wm:
            status = "error"
        elif wm and wm.get("error"):
            status = "decoder error"
        else:
            status = (wm or {}).get("status", "not-checked")
        inputs.add(case["input"]["id"])
        row["cells"][case["input"]["id"]] = {
            "status": status,
            "credential": case.get("finalVerdict"),
            "original": (orig or {}).get("status"),
            **({"decoded": wm["decoded"].get("value")} if wm and wm.get("decoded", {}).get("found") else {}),
        }
    return by_pipeline, sorted(inputs)


MARK = {"kept": "✅ kept", "lost": "❌ lost", "changed": "⚠️ changed", "not-checked": "· not checked", "decoder error": "💥 decoder error", "error": "💥 step error"}


def markdown(meta, by_pipeline, inputs, fp_rows):
    out = [f"## TrustMark {meta['trustmark']} (variant {meta['model']}, {meta['alg']})", ""]
    out.append("### Does the watermark survive each step?")
    out.append("")
    if not by_pipeline:
        out.append("No case in the report checked a watermark.")
    else:
        out.append("Each pipeline runs one step on the watermarked, signed fixtures. The cell is what TrustMark reads from the step's output, against the value the input's manifest records; the credential's verdict follows.")
        out.append("")
        out.append("| Pipeline | " + " | ".join(inputs) + " |")
        out.append("|---|" + "---|" * len(inputs))
        totals = {}
        for name, row in by_pipeline.items():
            cells = []
            for i in inputs:
                c = row["cells"].get(i)
                if not c:
                    cells.append("")
                    continue
                totals[c["status"]] = totals.get(c["status"], 0) + 1
                cells.append(f"{MARK.get(c['status'], c['status'])} ({c['credential']})")
            out.append(f"| {name} | " + " | ".join(cells) + " |")
        out.append("")
        out.append("Totals: " + ", ".join(f"{n} {s}" for s, n in sorted(totals.items())) + ".")
        bad_inputs = sorted({i for row in by_pipeline.values() for i, c in row["cells"].items() if c["original"] not in (None, "kept")})
        if bad_inputs:
            out.append("")
            out.append(f"The inputs themselves did not decode to their recorded watermark: {', '.join(bad_inputs)}. Their rows say little.")
    out.append("")
    out.append("### False positives: unmarked images reported as watermarked")
    out.append("")
    read = [r for r in fp_rows if "error" not in r]
    positives = [r for r in read if r["found"]]
    errors = [r for r in fp_rows if "error" in r]
    if not read:
        out.append("No unmarked image could be read.")
    else:
        rate = 100.0 * len(positives) / len(read)
        out.append(f"{len(positives)} of {len(read)} unmarked images decoded as watermarked ({rate:.1f}%).")
        if errors:
            out.append(f"{len(errors)} more could not be read here and are left out (such as HEIC).")
        out.append("")
        if positives:
            out.append("| File | Value read |")
            out.append("|---|---|")
            for r in positives:
                out.append(f"| {r['file']} | `{r['value']}` |")
            out.append("")
        out.append("The unmarked set is the fixtures' synthetic gradients (several seeds and formats) and, when it could be fetched, the real files of corpus/corpus.json. Some of those come from Adobe and other C2PA members and may carry a real TrustMark watermark, so a hit there is a lead to check, not proof of a false positive.")
    return "\n".join(out) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--report", required=True)
    p.add_argument("--unmarked", action="append", default=[])
    p.add_argument("--json")
    p.add_argument("--model", choices=tmplugin.MODELS, default=tmplugin.default_model())
    args = p.parse_args()

    with open(args.report, encoding="utf-8") as f:
        report = json.load(f)
    by_pipeline, inputs = pipeline_rows(report)

    t0 = time.time()
    tm = tmplugin.load(args.model)
    fp_rows = false_positives(tm, args.unmarked)
    try:
        from importlib.metadata import version

        tm_version = version("trustmark")
    except Exception:
        tm_version = "(version unknown)"
    meta = {"trustmark": tm_version, "model": args.model, "alg": tmplugin.alg_for(args.model), "seconds": round(time.time() - t0, 1)}

    print(markdown(meta, by_pipeline, inputs, fp_rows), end="")
    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        read = [r for r in fp_rows if "error" not in r]
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "schema": "provenancepath.trustmark-measure/v1",
                    **meta,
                    "pipelines": by_pipeline,
                    "falsePositives": {"decoded": len(read), "positives": sum(1 for r in read if r["found"]), "unreadable": len(fp_rows) - len(read), "files": fp_rows},
                },
                f,
                indent=2,
            )
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
