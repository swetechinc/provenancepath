/**
 * Extract the dcterms:provenance pointer to a remote manifest from an XMP
 * packet. Many signers also write an internal reference here
 * ("self#jumbf=..."), which points at the embedded store and is not remote,
 * so only http(s) URLs are returned.
 */
export function provenanceFromXmp(xmp: string): string | undefined {
  const attr = /dcterms:provenance\s*=\s*"([^"]*)"/.exec(xmp) ?? /dcterms:provenance\s*=\s*'([^']*)'/.exec(xmp);
  const elem = /<dcterms:provenance>([^<]*)<\/dcterms:provenance>/.exec(xmp);
  const raw = attr?.[1] ?? elem?.[1];
  if (!raw) return undefined;
  const value = decodeEntities(raw.trim());
  return /^https?:\/\//i.test(value) ? value : undefined;
}

function decodeEntities(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}
