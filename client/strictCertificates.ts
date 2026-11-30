/**
 * Extra checks on the server's certificate chain, on top of what
 * `@reclaimprotocol/tls` verifies (signatures up to a Mozilla root, validity,
 * host name).
 *
 * That library does not check basicConstraints: any certificate in the chain
 * may act as an issuer. Without this check, whoever holds an ordinary
 * certificate for their own domain could sign one for imap.example.com and
 * read the tunnel. So: every certificate the server sends after the leaf must
 * be a CA, and the leaf must be meant for TLS servers.
 */
import * as x509 from "@peculiar/x509";

const SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
const ANY_EKU = "2.5.29.37.0";

function parse(der: Uint8Array): x509.X509Certificate {
  return new x509.X509Certificate(der.slice().buffer as ArrayBuffer);
}

/** Throws when the chain must not be trusted. */
export function checkChainConstraints(chain: Uint8Array[]): void {
  if (!chain.length) throw new Error("The server sent no certificate");
  const [leaf, ...issuers] = chain.map(parse);
  const eku = leaf!.getExtension(x509.ExtendedKeyUsageExtension);
  if (eku && !eku.usages.some((usage) => usage === SERVER_AUTH || usage === ANY_EKU)) {
    throw new Error("The server certificate is not meant for TLS servers");
  }
  for (const issuer of issuers) {
    const constraints = issuer.getExtension(x509.BasicConstraintsExtension);
    // Self-signed roots without the extension are left to the root store; a
    // non-root intermediate must say it is a CA.
    const selfSigned = issuer.subject === issuer.issuer;
    if (!constraints?.ca && !selfSigned) {
      throw new Error(`Certificate "${issuer.subject}" in the chain is not a CA`);
    }
    const usage = issuer.getExtension(x509.KeyUsagesExtension);
    if (usage && !(usage.usages & x509.KeyUsageFlags.keyCertSign)) {
      throw new Error(`Certificate "${issuer.subject}" may not sign certificates`);
    }
  }
}
