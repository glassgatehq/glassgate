import crypto from 'node:crypto';

export type ApprovalSignatureAlgorithm = 'ecdsa-p256-sha256' | 'webauthn-es256' | 'ed25519';

/**
 * Verifies an approval proof signature against an enrolled public key PEM.
 * Supports both DER-encoded ECDSA signatures and raw 64-byte IEEE P1363 (r||s)
 * signatures (e.g., CryptoKit `P256.Signing.ECDSASignature.rawRepresentation`),
 * as well as Ed25519 signatures.
 */
export function verifyApprovalSignature(params: {
  algorithm: ApprovalSignatureAlgorithm;
  publicKeyPem: string;
  canonicalChallenge: string;
  signatureBase64: string;
}): boolean {
  try {
    const sigBuf = Buffer.from(params.signatureBase64, 'base64');
    const dataBuf = Buffer.from(params.canonicalChallenge, 'utf8');
    const pubKey = crypto.createPublicKey(params.publicKeyPem);

    if (params.algorithm === 'ed25519') {
      return crypto.verify(null, dataBuf, pubKey, sigBuf);
    }

    if (params.algorithm === 'ecdsa-p256-sha256' || params.algorithm === 'webauthn-es256') {
      // First try standard DER encoding
      if (crypto.verify('sha256', dataBuf, pubKey, sigBuf)) {
        return true;
      }
      // Fallback for 64-byte IEEE P1363 raw (r || s) encoding from iOS CryptoKit
      if (sigBuf.length === 64) {
        return crypto.verify(
          'sha256',
          dataBuf,
          { key: pubKey, dsaEncoding: 'ieee-p1363' },
          sigBuf,
        );
      }
    }
    return false;
  } catch {
    return false;
  }
}

export function publicKeyFingerprint(publicKeyPem: string): string {
  const der = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return `SHA256:${crypto.createHash('sha256').update(der).digest('base64').replace(/=+$/, '')}`;
}
