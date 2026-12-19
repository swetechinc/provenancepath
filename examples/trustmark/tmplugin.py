"""Shared by decode.py, encode.py and measure.py: loading TrustMark on the CPU, quietly.

ProvenancePath reads only the last line a plug-in prints, but TrustMark and
PyTorch print to stdout while they load, so everything they print is sent to
stderr instead.
"""
import contextlib
import os
import sys

# The variants that have an alg on the C2PA soft binding algorithm list.
MODELS = ("Q", "C", "P")
# Adobe's C2PA example (c2pa/c2pa_watermark_example.py) uses BCH_4: 68 bits of payload, 4 bit flips corrected.
DEFAULT_SCHEMA = 2


def alg_for(model):
    return f"com.adobe.trustmark.{model}"


def default_model():
    model = os.environ.get("TRUSTMARK_MODEL", "Q")
    if model not in MODELS:
        sys.exit(f"TRUSTMARK_MODEL must be one of {', '.join(MODELS)}")
    return model


def load(model, schema=DEFAULT_SCHEMA):
    """A TrustMark instance on the CPU. The first call downloads the model files into the package's folder."""
    with contextlib.redirect_stdout(sys.stderr):
        from trustmark import TrustMark

        return TrustMark(verbose=False, model_type=model, encoding_type=schema, device="cpu", loadRemover=False)


def open_rgb(path):
    """The image as RGB, and its alpha channel when it has one."""
    from PIL import Image

    image = Image.open(path)
    image.load()
    alpha = image.getchannel("A") if image.mode in ("RGBA", "LA") else None
    return image, image.convert("RGB"), alpha


def decode(tm, path):
    """(found, value, schema): value is "<schema>*<bits>", as Adobe's C2PA example records it."""
    _, rgb, _ = open_rgb(path)
    with contextlib.redirect_stdout(sys.stderr):
        bits, found, schema = tm.decode(rgb, MODE="binary")
    if not found:
        return False, None, schema
    return True, f"{schema}*{bits}", schema
