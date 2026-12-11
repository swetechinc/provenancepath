import "reflect-metadata";
import { webcrypto } from "node:crypto";
import * as x509 from "@peculiar/x509";

// @peculiar/x509 expects the DOM Crypto type; Node's webcrypto implements it.
x509.cryptoProvider.set(webcrypto as unknown as Parameters<typeof x509.cryptoProvider.set>[0]);
type KeyPair = webcrypto.CryptoKeyPair;

const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as const;
const DAY = 86_400_000;

export interface TestSigner {
  /** PEM chain: end-entity certificate first, then the issuing CA. */
  certChainPem: string;
  /** PKCS#8 PEM private key. */
  privateKeyPem: string;
  commonName: string;
}

export interface TestCa {
  name: string;
  certPem: string;
  issueSigner(commonName: string, options?: { validDays?: number }): Promise<TestSigner>;
}

function pem(label: string, der: ArrayBuffer): string {
  const b64 = Buffer.from(der).toString("base64").match(/.{1,64}/g)!.join("\n");
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

let serialCounter = 1;
function nextSerial(): string {
  // Unique per process; combined with a random prefix to avoid collisions across runs.
  const rand = Buffer.from(webcrypto.getRandomValues(new Uint8Array(8))).toString("hex");
  return `${rand}${(serialCounter++).toString(16).padStart(4, "0")}`.replace(/^[89a-f]/, "1");
}

/**
 * Create a throwaway certificate authority for test signing.
 *
 * The certificates follow the C2PA signer profile (EC P-256, end-entity with
 * digitalSignature key usage and the emailProtection EKU, CA:FALSE, key
 * identifiers). They are for tests only and are never trusted outside a
 * ProvenancePath trust policy that names them explicitly.
 */
export async function createTestCa(name = "ProvenancePath Test Root CA", validDays = 3650): Promise<TestCa> {
  const keys = (await webcrypto.subtle.generateKey(ALG, true, ["sign", "verify"])) as KeyPair;
  const now = Date.now();
  const ca = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: nextSerial(),
    name: `CN=${name}, O=ProvenancePath Test Fixtures, C=US`,
    notBefore: new Date(now - DAY),
    notAfter: new Date(now + validDays * DAY),
    keys,
    signingAlgorithm: ALG,
    extensions: [
      new x509.BasicConstraintsExtension(true, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
    ],
  });
  const certPem = ca.toString("pem") + "\n";

  return {
    name,
    certPem,
    async issueSigner(commonName, options = {}) {
      const eeKeys = (await webcrypto.subtle.generateKey(ALG, true, ["sign", "verify"])) as KeyPair;
      const cert = await x509.X509CertificateGenerator.create({
        serialNumber: nextSerial(),
        subject: `CN=${commonName}, O=ProvenancePath Test Fixtures, C=US`,
        issuer: ca.subject,
        notBefore: new Date(now - DAY),
        notAfter: new Date(now + (options.validDays ?? 365) * DAY),
        signingKey: keys.privateKey,
        publicKey: eeKeys.publicKey,
        signingAlgorithm: ALG,
        extensions: [
          new x509.BasicConstraintsExtension(false, undefined, true),
          new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
          new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.emailProtection]),
          await x509.SubjectKeyIdentifierExtension.create(eeKeys.publicKey),
          await x509.AuthorityKeyIdentifierExtension.create(keys.publicKey),
        ],
      });
      const pkcs8 = await webcrypto.subtle.exportKey("pkcs8", eeKeys.privateKey);
      return {
        certChainPem: cert.toString("pem") + "\n" + certPem,
        privateKeyPem: pem("PRIVATE KEY", pkcs8),
        commonName,
      };
    },
  };
}
