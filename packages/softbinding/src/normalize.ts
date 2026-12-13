/**
 * Image normalization for the ISCC Image-Code, done the way iscc-sdk 0.9.7
 * does it with Pillow, so that the same file gives the same code:
 *
 * 1. turn the image upright from its EXIF orientation,
 * 2. put transparent pixels on white,
 * 3. trim near-uniform borders (tolerance 16, up to 16 passes),
 * 4. convert to gray with Pillow's integer formula,
 * 5. shrink to 32 x 32 with Pillow's bicubic resampler (fixed point, 22 bits).
 *
 * Decoding uses sharp (libvips). Files with an ICC profile other than sRGB,
 * CMYK files and 16-bit files can differ from Pillow by a few bits, because
 * the two libraries convert their colours differently.
 */
import sharp from "sharp";

/**
 * Images larger than this are not decoded for the Image-Code: Pillow's own
 * decompression-bomb limit (89,478,485 pixels). Above it the fingerprint has
 * only the Data-Code and Instance-Code, and says the image was not decoded.
 */
export const MAX_PIXELS = 89_478_485;

export interface RgbImage {
  width: number;
  height: number;
  /** 3 bytes per pixel, row by row. */
  data: Uint8Array;
}

/** Decodes a still image (or the first frame) to upright 8-bit RGB with transparency put on white. */
export async function decodeRgb(bytes: Uint8Array): Promise<RgbImage> {
  const { data, info } = await sharp(bytes, { failOn: "none", limitInputPixels: MAX_PIXELS })
    .rotate()
    .raw({ depth: "uchar" })
    .toBuffer({ resolveWithObject: true });
  const { width, height, channels } = info;
  const out = new Uint8Array(width * height * 3);
  for (let p = 0; p < width * height; p++) {
    const i = p * channels;
    if (channels === 1 || channels === 2) {
      const v = data[i]!;
      const a = channels === 2 ? data[i + 1]! : 255;
      out.fill(blendOnWhite(v, a), p * 3, p * 3 + 3);
    } else {
      const a = channels === 4 ? data[i + 3]! : 255;
      out[p * 3] = blendOnWhite(data[i]!, a);
      out[p * 3 + 1] = blendOnWhite(data[i + 1]!, a);
      out[p * 3 + 2] = blendOnWhite(data[i + 2]!, a);
    }
  }
  return { width, height, data: out };
}

/** Pillow's paste with a mask onto white: DIV255(255 * (255 - a) + v * a). */
function blendOnWhite(v: number, a: number): number {
  if (a === 255) return v;
  const t = 255 * (255 - a) + v * a + 128;
  return ((t >> 8) + t) >> 8;
}

type Box = [left: number, top: number, right: number, bottom: number];

/** Bounding box of pixels where any channel differs from the top-left pixel by more than `tolerance`. */
function borderBox(img: RgbImage, tolerance: number): Box | null {
  const { width, height, data } = img;
  const r = data[0]!;
  const g = data[1]!;
  const b = data[2]!;
  let left = width;
  let top = height;
  let right = -1;
  let bottom = -1;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 3;
      if (Math.abs(data[i]! - r) > tolerance || Math.abs(data[i + 1]! - g) > tolerance || Math.abs(data[i + 2]! - b) > tolerance) {
        if (x < left) left = x;
        if (x > right) right = x;
        if (y < top) top = y;
        if (y > bottom) bottom = y;
      }
    }
  }
  return right < 0 ? null : [left, top, right + 1, bottom + 1];
}

function crop(img: RgbImage, [l, t, r, b]: Box): RgbImage {
  const width = r - l;
  const height = b - t;
  const data = new Uint8Array(width * height * 3);
  for (let y = 0; y < height; y++) data.set(img.data.subarray(((t + y) * img.width + l) * 3, ((t + y) * img.width + r) * 3), y * width * 3);
  return { width, height, data };
}

const TRIM_MAX_PASSES = 16;

/** iscc-sdk image_trim_tolerant: repeated near-uniform border crops that keep smooth gradients. */
export function trimTolerant(img: RgbImage, tolerance = 16): RgbImage {
  for (let pass = 0; pass < TRIM_MAX_PASSES; pass++) {
    const box = borderBox(img, tolerance);
    if (!box || (box[0] === 0 && box[1] === 0 && box[2] === img.width && box[3] === img.height)) break;
    const sides = Number(box[0] > 0) + Number(box[1] > 0) + Number(box[2] < img.width) + Number(box[3] < img.height);
    if (sides === 1) {
      const strict = borderBox(img, tolerance >> 1);
      if (!strict || strict.some((v, i) => v !== box[i])) break;
    }
    img = crop(img, box);
  }
  return img;
}

/** Pillow's RGB to L conversion: (r * 19595 + g * 38470 + b * 7471 + 0x8000) >> 16. */
export function toGray(img: RgbImage): Uint8Array {
  const out = new Uint8Array(img.width * img.height);
  for (let p = 0; p < out.length; p++) {
    const i = p * 3;
    out[p] = (img.data[i]! * 19595 + img.data[i + 1]! * 38470 + img.data[i + 2]! * 7471 + 0x8000) >> 16;
  }
  return out;
}

// --- Pillow's resampler (libImaging/Resample.c), bicubic, 8 bits per channel ---

const PRECISION_BITS = 32 - 8 - 2;

function bicubic(x: number): number {
  const a = -0.5;
  if (x < 0) x = -x;
  if (x < 1) return ((a + 2) * x - (a + 3)) * x * x + 1;
  if (x < 2) return (((x - 5) * x + 8) * x - 4) * a;
  return 0;
}

interface Coeffs {
  ksize: number;
  bounds: Int32Array;
  kk: Int32Array;
}

function precompute(inSize: number, outSize: number): Coeffs {
  const scale = inSize / outSize;
  const filterscale = Math.max(1, scale);
  const support = 2 * filterscale;
  const ksize = Math.ceil(support) * 2 + 1;
  const bounds = new Int32Array(outSize * 2);
  const pre = new Float64Array(outSize * ksize);
  for (let xx = 0; xx < outSize; xx++) {
    const center = (xx + 0.5) * scale;
    const ss = 1 / filterscale;
    let xmin = Math.trunc(center - support + 0.5);
    if (xmin < 0) xmin = 0;
    let xmax = Math.trunc(center + support + 0.5);
    if (xmax > inSize) xmax = inSize;
    xmax -= xmin;
    let ww = 0;
    for (let x = 0; x < xmax; x++) {
      const w = bicubic((x + xmin - center + 0.5) * ss);
      pre[xx * ksize + x] = w;
      ww += w;
    }
    for (let x = 0; x < xmax; x++) if (ww !== 0) pre[xx * ksize + x]! /= ww;
    bounds[xx * 2] = xmin;
    bounds[xx * 2 + 1] = xmax;
  }
  const kk = new Int32Array(pre.length);
  for (let i = 0; i < pre.length; i++) {
    const v = pre[i]!;
    kk[i] = v < 0 ? Math.trunc(-0.5 + v * (1 << PRECISION_BITS)) : Math.trunc(0.5 + v * (1 << PRECISION_BITS));
  }
  return { ksize, bounds, kk };
}

function clip8(v: number): number {
  if (v >= 1 << PRECISION_BITS << 8) return 255;
  if (v <= 0) return 0;
  return v >> PRECISION_BITS;
}

/** Resizes a gray image the way Pillow's Image.resize(size, BICUBIC) does, bit for bit. */
export function resizeGrayBicubic(src: Uint8Array, width: number, height: number, outW: number, outH: number): Uint8Array {
  const needH = outW !== width;
  const needV = outH !== height;
  const h = precompute(width, outW);
  const v = precompute(height, outH);
  let img = src;
  let imgW = width;
  let imgH = height;
  if (needH) {
    const first = v.bounds[0]!;
    const last = v.bounds[outH * 2 - 2]! + v.bounds[outH * 2 - 1]!;
    for (let i = 0; i < outH; i++) v.bounds[i * 2]! -= first;
    const rows = last - first;
    const tmp = new Uint8Array(outW * rows);
    for (let y = 0; y < rows; y++) {
      const row = (y + first) * width;
      for (let xx = 0; xx < outW; xx++) {
        const xmin = h.bounds[xx * 2]!;
        const xmax = h.bounds[xx * 2 + 1]!;
        let ss = 1 << (PRECISION_BITS - 1);
        for (let x = 0; x < xmax; x++) ss += src[row + x + xmin]! * h.kk[xx * h.ksize + x]!;
        tmp[y * outW + xx] = clip8(ss);
      }
    }
    img = tmp;
    imgW = outW;
    imgH = rows;
  }
  if (!needV) return img;
  const out = new Uint8Array(outW * outH);
  for (let yy = 0; yy < outH; yy++) {
    const ymin = v.bounds[yy * 2]!;
    const ymax = v.bounds[yy * 2 + 1]!;
    for (let xx = 0; xx < imgW; xx++) {
      let ss = 1 << (PRECISION_BITS - 1);
      for (let y = 0; y < ymax; y++) ss += img[(ymin + y) * imgW + xx]! * v.kk[yy * v.ksize + y]!;
      out[yy * outW + xx] = clip8(ss);
    }
  }
  void imgH;
  return out;
}

/** The 1024 normalized gray pixels that the Image-Code is computed from. */
export async function normalizeImage(bytes: Uint8Array): Promise<Uint8Array> {
  const rgb = trimTolerant(await decodeRgb(bytes));
  return resizeGrayBicubic(toGray(rgb), rgb.width, rgb.height, 32, 32);
}
