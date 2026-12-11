# Security policy

ProvenancePath parses untrusted media files. Please report vulnerabilities privately through GitHub security advisories on this repository rather than in public issues.

Design rules the code follows:

- Parsers bounds-check every length field and report malformed input as problems instead of throwing or reading out of range.
- The verifier does not fetch remote manifests or OCSP responses unless explicitly enabled, to avoid server-side request forgery from URLs embedded in media.
- Fixture certificates are throwaway test credentials and are labelled as such in every generated index.
