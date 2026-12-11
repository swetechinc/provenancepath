/** Extract the dcterms:provenance pointer (remote manifest URL) from an XMP packet. */
export function provenanceFromXmp(xmp: string): string | undefined {
  const attr = /dcterms:provenance\s*=\s*"([^"]*)"/.exec(xmp) ?? /dcterms:provenance\s*=\s*'([^']*)'/.exec(xmp);
  if (attr?.[1]) return decodeEntities(attr[1].trim());
  const elem = /<dcterms:provenance>([^<]*)<\/dcterms:provenance>/.exec(xmp);
  if (elem?.[1]) return decodeEntities(elem[1].trim());
  return undefined;
}

function decodeEntities(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}
