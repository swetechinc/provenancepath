/**
 * A small CBOR decoder (RFC 8949) for the C2PA assertions and proof boxes that
 * ProvenancePath reads itself. Maps come back as plain objects with string keys,
 * byte strings as Uint8Array, tags are dropped (their content is kept). Depth,
 * item count and lengths are bounded, so a crafted input fails instead of
 * hanging or allocating without limit.
 */

export class CborError extends Error {}

const MAX_DEPTH = 64;
const MAX_ITEMS = 1_000_000;

export type CborValue = number | bigint | string | boolean | null | undefined | Uint8Array | CborValue[] | { [key: string]: CborValue };

/**
 * Decode the first CBOR item in `buf`. Trailing bytes are allowed only when
 * they are zeros (C2PA pads proof boxes that way); anything else is an error.
 */
export function decodeCbor(buf: Uint8Array): CborValue {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let p = 0;
  let items = 0;
  const need = (n: number) => {
    if (n < 0 || p + n > buf.length) throw new CborError("cut off");
  };
  const arg = (info: number): number | bigint => {
    if (info < 24) return info;
    if (info === 24) { need(1); return buf[p++]!; }
    if (info === 25) { need(2); const v = dv.getUint16(p); p += 2; return v; }
    if (info === 26) { need(4); const v = dv.getUint32(p); p += 4; return v; }
    if (info === 27) {
      need(8);
      const v = dv.getBigUint64(p);
      p += 8;
      return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
    }
    throw new CborError(`unsupported length encoding ${info}`);
  };
  const len = (info: number): number => {
    const v = arg(info);
    if (typeof v === "bigint" || v > buf.length) throw new CborError("length beyond the data");
    return v;
  };
  const item = (depth: number): CborValue => {
    if (depth > MAX_DEPTH) throw new CborError("nested too deeply");
    if (++items > MAX_ITEMS) throw new CborError("too many items");
    need(1);
    const ib = buf[p++]!;
    const major = ib >> 5;
    const info = ib & 31;
    switch (major) {
      case 0:
        return arg(info);
      case 1: {
        const v = arg(info);
        return typeof v === "bigint" ? -1n - v : -1 - v;
      }
      case 2:
      case 3: {
        let bytes: Uint8Array;
        if (info === 31) {
          const parts: Uint8Array[] = [];
          for (;;) {
            need(1);
            if (buf[p] === 0xff) { p++; break; }
            const part = item(depth + 1);
            if (!(part instanceof Uint8Array) && typeof part !== "string") throw new CborError("bad chunk in an indefinite string");
            parts.push(typeof part === "string" ? new TextEncoder().encode(part) : part);
          }
          bytes = new Uint8Array(Buffer.concat(parts));
        } else {
          const n = len(info);
          need(n);
          bytes = buf.slice(p, p + n);
          p += n;
        }
        return major === 2 ? bytes : new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      }
      case 4: {
        const out: CborValue[] = [];
        if (info === 31) {
          for (;;) {
            need(1);
            if (buf[p] === 0xff) { p++; break; }
            out.push(item(depth + 1));
          }
        } else {
          const n = len(info);
          for (let i = 0; i < n; i++) out.push(item(depth + 1));
        }
        return out;
      }
      case 5: {
        const out: { [key: string]: CborValue } = Object.create(null);
        const entry = () => {
          const k = item(depth + 1);
          const key = typeof k === "string" ? k : typeof k === "number" || typeof k === "bigint" ? String(k) : undefined;
          if (key === undefined) throw new CborError("map key that is not text or a number");
          out[key] = item(depth + 1);
        };
        if (info === 31) {
          for (;;) {
            need(1);
            if (buf[p] === 0xff) { p++; break; }
            entry();
          }
        } else {
          const n = len(info);
          for (let i = 0; i < n; i++) entry();
        }
        return out;
      }
      case 6:
        arg(info);
        return item(depth + 1);
      default: {
        if (info === 20) return false;
        if (info === 21) return true;
        if (info === 22) return null;
        if (info === 23) return undefined;
        if (info === 25) {
          need(2);
          const h = dv.getUint16(p);
          p += 2;
          const e = (h >> 10) & 31;
          const m = h & 1023;
          const s = h & 0x8000 ? -1 : 1;
          return s * (e === 0 ? m * 2 ** -24 : e === 31 ? (m ? NaN : Infinity) : (m + 1024) * 2 ** (e - 25));
        }
        if (info === 26) { need(4); const v = dv.getFloat32(p); p += 4; return v; }
        if (info === 27) { need(8); const v = dv.getFloat64(p); p += 8; return v; }
        if (info < 20) return info;
        if (info === 24) { need(1); return buf[p++]!; }
        throw new CborError(`unexpected simple value ${info}`);
      }
    }
  };
  const value = item(0);
  for (; p < buf.length; p++) if (buf[p] !== 0) throw new CborError("data after the CBOR item");
  return value;
}
