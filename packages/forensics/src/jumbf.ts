import { sha256Hex } from "@provenancepath/core";
/**
 * Minimal JUMBF (ISO/IEC 19566-5) reader: just enough to recognise a C2PA
 * manifest store and list the manifests inside it. It never trusts lengths
 * blindly: every read is bounds-checked and malformed input yields problems,
 * not exceptions.
 */

/** UUID of a C2PA manifest store superbox: "c2pa" 0011-0010-8000-00AA00389B71. */
export const C2PA_STORE_UUID = "6332706100110010800000aa00389b71";
/** UUID of a C2PA manifest superbox ("c2ma"). */
export const C2PA_MANIFEST_UUID = "63326d6100110010800000aa00389b71";

export interface BoxHeader {
  type: string;
  /** Offset of the box start within the buffer. */
  offset: number;
  /** Total box length including header. */
  length: number;
  headerLength: number;
}

export function readBoxHeader(buf: Uint8Array, offset: number, end = buf.length): BoxHeader | null {
  if (offset + 8 > end) return null;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let length = dv.getUint32(offset);
  const type = String.fromCharCode(buf[offset + 4]!, buf[offset + 5]!, buf[offset + 6]!, buf[offset + 7]!);
  let headerLength = 8;
  if (length === 1) {
    if (offset + 16 > end) return null;
    const big = dv.getBigUint64(offset + 8);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    length = Number(big);
    headerLength = 16;
  } else if (length === 0) {
    length = end - offset;
  }
  if (length < headerLength || offset + length > end) return null;
  return { type, offset, length, headerLength };
}

export interface JumbfDescription {
  uuid: string;
  label?: string;
}

/** Parse the jumd description box that must open every jumb superbox. */
export function readDescription(buf: Uint8Array, superbox: BoxHeader): JumbfDescription | null {
  const start = superbox.offset + superbox.headerLength;
  const end = superbox.offset + superbox.length;
  const d = readBoxHeader(buf, start, end);
  if (!d || d.type !== "jumd") return null;
  const p = d.offset + d.headerLength;
  const dEnd = d.offset + d.length;
  if (p + 17 > dEnd) return null;
  const uuid = Buffer.from(buf.subarray(p, p + 16)).toString("hex");
  const toggles = buf[p + 16]!;
  let label: string | undefined;
  if (toggles & 0x02) {
    let q = p + 17;
    while (q < dEnd && buf[q] !== 0) q++;
    label = Buffer.from(buf.subarray(p + 17, q)).toString("utf8");
  }
  return { uuid, ...(label !== undefined ? { label } : {}) };
}

export interface StoreInfo {
  isC2paStore: boolean;
  manifestLabels: string[];
  problems: string[];
  /** SHA-256 of each manifest superbox, by label. A parent manifest copied into a derivative's store must hash the same. */
  manifestSha256: Record<string, string>;
}

/** Inspect a buffer that should contain one C2PA store superbox. */
export function inspectStore(buf: Uint8Array): StoreInfo {
  const problems: string[] = [];
  const top = readBoxHeader(buf, 0);
  if (!top || top.type !== "jumb") return { isC2paStore: false, manifestLabels: [], problems: ["no JUMBF superbox at start of store"], manifestSha256: {} };
  const desc = readDescription(buf, top);
  if (!desc) return { isC2paStore: false, manifestLabels: [], problems: ["superbox has no description box"], manifestSha256: {} };
  const isC2paStore = desc.uuid === C2PA_STORE_UUID || desc.label === "c2pa";
  if (!isC2paStore) return { isC2paStore: false, manifestLabels: [], problems, manifestSha256: {} };
  if (top.offset + top.length !== buf.length) problems.push(`store length ${buf.length} differs from superbox length ${top.length}`);

  const manifestLabels: string[] = [];
  const manifestSha256: Record<string, string> = {};
  // Skip the description box, then walk children.
  const first = readBoxHeader(buf, top.offset + top.headerLength, top.offset + top.length);
  let p = first ? first.offset + first.length : top.offset + top.length;
  const end = top.offset + top.length;
  while (p < end) {
    const child = readBoxHeader(buf, p, end);
    if (!child) {
      problems.push(`malformed box at store offset ${p}`);
      break;
    }
    if (child.type === "jumb") {
      const cd = readDescription(buf, child);
      if (cd?.label) {
        manifestLabels.push(cd.label);
        manifestSha256[cd.label] = sha256Hex(buf.subarray(child.offset, child.offset + child.length));
      }
      else problems.push(`manifest superbox at store offset ${p} has no label`);
    }
    p += child.length;
  }
  return { isC2paStore, manifestLabels, problems, manifestSha256 };
}
