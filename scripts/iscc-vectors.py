"""Writes the ISCC reference vectors that packages/softbinding tests against.

Developer tool, not part of the packages. Needs Python with iscc-core 1.5.0,
iscc-sdk 0.9.7 and Pillow:  python -m pip install iscc-core==1.5.0 iscc-sdk==0.9.7
Run from the repository root:  python scripts/iscc-vectors.py

It copies iscc-core's own conformance vectors (Apache-2.0) for the algorithms
ProvenancePath implements, adds Data-Codes for longer pseudo-random inputs, and
draws a few small test images whose Image-Codes and normalized pixels come from
iscc-sdk, so the TypeScript normalization can be checked bit for bit.
"""
import base64, io, json, os, random
from importlib import resources

import iscc_core as ic
import iscc_sdk as idk
from PIL import Image, ImageDraw

OUT = os.path.join("packages", "softbinding", "test", "vectors")
os.makedirs(OUT, exist_ok=True)

conf = json.loads(resources.files("iscc_core").joinpath("data.json").read_text())
vectors = {
    "source": f"iscc-core {ic.__version__}, iscc-sdk {idk.__version__}",
    "conformance": {k: conf[k] for k in ("gen_image_code_v0", "gen_data_code_v0", "gen_instance_code_v0", "encode_seq", "decode_seq")},
}


def lcg_bytes(seed, n):
    """Same generator as lcgBytes in the tests: x = (x * 1103515245 + 12345) mod 2^31, high byte."""
    x, out = seed, bytearray()
    for _ in range(n):
        x = (x * 1103515245 + 12345) % (1 << 31)
        out.append(x >> 23)
    return bytes(out)


vectors["data"] = []
for seed, n in [(1, 1), (2, 100), (3, 1023), (4, 4096), (5, 70_000), (6, 300_000), (7, 2_200_000)]:
    data = lcg_bytes(seed, n)
    vectors["data"].append({
        "seed": seed, "length": n,
        "data256": ic.gen_data_code_v0(io.BytesIO(data), bits=256)["iscc"],
        "instance256": ic.gen_instance_code_v0(io.BytesIO(data), bits=256)["iscc"],
    })

rnd = random.Random(15)


def photo(w, h):
    img = Image.new("RGB", (w, h))
    px = img.load()
    for y in range(h):
        for x in range(w):
            px[x, y] = ((x * 255) // w, (y * 255) // h, (x * y) % 256)
    d = ImageDraw.Draw(img)
    for _ in range(25):
        x0, y0 = rnd.randrange(w), rnd.randrange(h)
        d.ellipse([x0, y0, x0 + rnd.randrange(5, w // 3 + 6), y0 + rnd.randrange(5, h // 3 + 6)],
                  fill=(rnd.randrange(256), rnd.randrange(256), rnd.randrange(256)))
    return img


images = []


def save(name, img, **kw):
    path = os.path.join(OUT, name)
    img.save(path, **kw)
    images.append(name)


base = photo(320, 240)
save("photo.jpg", base, quality=90)
bordered = Image.new("RGB", (380, 300), (255, 255, 255))
bordered.paste(base, (30, 30))
save("bordered.png", bordered)
rgba = base.convert("RGBA")
alpha = Image.new("L", base.size, 0)
ImageDraw.Draw(alpha).ellipse([20, 10, 300, 230], fill=200)
ImageDraw.Draw(alpha).rectangle([100, 60, 220, 180], fill=255)
rgba.putalpha(alpha)
save("transparent.png", rgba)
exif = Image.Exif()
exif[0x0112] = 6
save("rotated.jpg", photo(200, 120), quality=92, exif=exif)
save("gray.png", base.convert("L"))
pal = base.convert("P", palette=Image.ADAPTIVE, colors=64)
pal.info["transparency"] = 0
save("palette.png", pal, transparency=0)
save("tiny.png", photo(20, 15))
save("wide.png", photo(1000, 37))
save("photo.webp", photo(256, 256), quality=85)
flat = Image.new("RGB", (64, 64), (40, 90, 160))
save("flat.png", flat)

vectors["images"] = []
for name in images:
    path = os.path.join(OUT, name)
    pixels = list(idk.image_normalize(Image.open(path)))
    vectors["images"].append({
        "file": name,
        "pixels": base64.b64encode(bytes(pixels)).decode(),
        "image256": ic.gen_image_code_v0(pixels, bits=256)["iscc"],
    })

with open(os.path.join(OUT, "iscc-vectors.json"), "w") as f:
    json.dump(vectors, f, indent=1)
print("wrote", len(images), "images and", os.path.join(OUT, "iscc-vectors.json"))
