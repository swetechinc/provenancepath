# TrustMark

Measures what common image steps do to an [Adobe TrustMark](https://github.com/adobe/trustmark) watermark (variant Q, MIT licensed) and to the Content Credential that records it, and how often TrustMark reads a watermark in images that have none.

A watermark is a soft binding that lives in the pixels: when a pipeline strips the credential, decoding the watermark can still lead back to the manifest. It only helps if it survives the pipeline, and if a decoder does not find watermarks that are not there. TrustMark's blind decoder is known to report some unmarked images as marked, which is why the false positive rate is measured beside survival.

## What it measures

- **Survival.** `run.sh` makes JPEG, PNG and WebP fixtures, marks each with `encode.py` before signing (the soft binding assertion records `com.adobe.trustmark.Q` and the value, as in Adobe's C2PA example), and runs each through one step per pipeline in [provenancepath.yml](provenancepath.yml): a copy, stripping the credential, sharp re-encodes, JPEG at quality 50, resizes, WebP, AVIF and PNG conversion, a square crop, a 90° turn, and ImageMagick crop, resize and JPEG at quality 75. After each step `decode.py` reads the watermark, and the `watermark: kept` check reads `kept`, `lost` or `changed` (another value: another watermark, or a false positive). The report also gives what happened to the credential.
- **False positives.** `measure.py` decodes unmarked images: the fixtures' synthetic images in four formats and several seeds, and the real files of [corpus/corpus.json](../../corpus/corpus.json) when they can be fetched. Some of those come from Adobe and other C2PA members and may carry a real watermark, so a hit there is a lead to check.

It prints a markdown summary and writes `out/trustmark/` (`report.json`, `report.md`, `summary.md`, `measure.json`).

## Results

First measured in CI on 2026-12-19, in two runs: the watermark survived 33 of 42 steps each time, and was lost on every 90° turn and on some small resizes and conversions; once, a 96 px JPEG thumbnail decoded to a different value. TrustMark read a watermark in 2 of 97 unmarked images. The table and what it means are in [docs/compatibility.md](../../docs/compatibility.md#found-again-by-watermark-adobe-trustmark-2026-12-19).

TrustMark's models download from Adobe's server on first use, so this repository measures it in CI: the TrustMark job in the [Compatibility matrix workflow](../../.github/workflows/compat.yml) runs on pull requests that touch watermark code, and on demand. The summary is in the job log and the job summary, and the files are in the `trustmark` artifact.

## Running it

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install --index-url https://download.pytorch.org/whl/cpu torch torchvision   # the CPU build, much smaller than the default
pip install -r requirements.txt
cd ../.. && pnpm install && pnpm build && bash examples/trustmark/run.sh
```

The first call downloads the model files (a few hundred MB) into the `trustmark` package's folder. ImageMagick is needed for its three pipelines. Each decode starts Python and loads the model, which takes a few seconds; `UNMARKED_SEEDS` (default 20) sets how many synthetic seeds `run.sh` decodes for false positives.

## The plug-in

`decode.py` and `encode.py` are ProvenancePath watermark plug-ins, and can be used on their own:

```sh
provenancepath lookup photo.jpg --index ./manifests --watermark-decoder "python3 examples/trustmark/decode.py"
provenancepath fixtures fx --cases watermark --watermark-encoder "python3 examples/trustmark/encode.py"
```

- `decode.py IMAGE` prints `{"alg": "com.adobe.trustmark.Q", "found": true, "value": "2*0110…"}`, or `"found": false`. The value is the schema number, `*`, and the payload bits, as Adobe's C2PA example writes it. TrustMark gives no confidence score.
- `encode.py INPUT OUTPUT [VALUE]` marks a copy with VALUE, or with a random 68-bit identifier (BCH_4, as in Adobe's example), and prints `{"alg", "value"}`. JPEG is written at quality 95, WebP and AVIF at 90; EXIF, the ICC profile and alpha are kept.
- `--model C` or `P` (or `TRUSTMARK_MODEL`) picks another variant; each is a different alg. Both run on the CPU.
