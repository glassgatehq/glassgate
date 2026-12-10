import crypto from 'node:crypto';

export interface PkcePair {
  verifier: string;
  challenge: string;
}

export function createPkcePair(): PkcePair {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function sshString(data: Buffer | string): Buffer {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function sshMpint(bytes: Buffer): Buffer {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start += 1;
  const stripped = bytes.subarray(start);
  if (stripped.length === 0) return sshString(Buffer.alloc(0));
  if ((stripped[0] ?? 0) & 0x80) {
    return sshString(Buffer.concat([Buffer.from([0x00]), stripped]));
  }
  return sshString(stripped);
}

export interface P256KeyPairHelper {
  algorithm: 'ecdsa-p256-sha256';
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
  signChallenge(canonicalChallenge: string): string;
  spkiOpenSsh(comment?: string): { authorizedKey: string; blob: Buffer };
  signGitCommitSshSig(commitBytes: Buffer, comment?: string): string;
}

export function generateP256KeyPair(): P256KeyPairHelper {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

  const spkiOpenSsh = (comment = 'glassgate-test'): { authorizedKey: string; blob: Buffer } => {
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    const x = Buffer.from(jwk.x, 'base64url');
    const y = Buffer.from(jwk.y, 'base64url');
    const qPoint = Buffer.concat([Buffer.from([0x04]), x, y]);
    const blob = Buffer.concat([
      sshString('ecdsa-sha2-nistp256'),
      sshString('nistp256'),
      sshString(qPoint),
    ]);
    return {
      authorizedKey: `ecdsa-sha2-nistp256 ${blob.toString('base64')} ${comment}`,
      blob,
    };
  };

  return {
    algorithm: 'ecdsa-p256-sha256',
    privateKey,
    publicKey,
    publicKeyPem,
    signChallenge(canonicalChallenge: string): string {
      return crypto
        .sign('sha256', Buffer.from(canonicalChallenge, 'utf8'), privateKey)
        .toString('base64');
    },
    spkiOpenSsh,
    signGitCommitSshSig(commitBytes: Buffer, comment = 'glassgate-test'): string {
      const { blob } = spkiOpenSsh(comment);
      const payloadHash = crypto.createHash('sha512').update(commitBytes).digest();
      const preimage = Buffer.concat([
        Buffer.from('SSHSIG', 'ascii'),
        sshString('git'),
        sshString(Buffer.alloc(0)),
        sshString('sha512'),
        sshString(payloadHash),
      ]);
      const rs64 = crypto.sign('sha256', preimage, { key: privateKey, dsaEncoding: 'ieee-p1363' });
      const innerSig = Buffer.concat([
        sshMpint(rs64.subarray(0, 32)),
        sshMpint(rs64.subarray(32, 64)),
      ]);
      const outerSig = Buffer.concat([
        sshString('ecdsa-sha2-nistp256'),
        sshString(innerSig),
      ]);
      const ver = Buffer.alloc(4);
      ver.writeUInt32BE(1, 0);
      const packet = Buffer.concat([
        Buffer.from('SSHSIG', 'ascii'),
        ver,
        sshString(blob),
        sshString('git'),
        sshString(Buffer.alloc(0)),
        sshString('sha512'),
        sshString(outerSig),
      ]);
      const b64 = packet.toString('base64');
      const lines = b64.match(/.{1,70}/g) ?? [b64];
      return `-----BEGIN SSH SIGNATURE-----\n${lines.join('\n')}\n-----END SSH SIGNATURE-----\n`;
    },
  };
}

export interface Ed25519KeyPairHelper {
  algorithm: 'ed25519';
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
  signChallenge(canonicalChallenge: string): string;
  sshPublicKey(comment?: string): string;
}

export function generateEd25519KeyPair(): Ed25519KeyPairHelper {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

  return {
    algorithm: 'ed25519',
    privateKey,
    publicKey,
    publicKeyPem,
    signChallenge(canonicalChallenge: string): string {
      return crypto
        .sign(null, Buffer.from(canonicalChallenge, 'utf8'), privateKey)
        .toString('base64');
    },
    sshPublicKey(comment = 'glassgate-ed25519-test'): string {
      const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
      const rawPub = Buffer.from(jwk.x, 'base64url');
      const blob = Buffer.concat([sshString('ssh-ed25519'), sshString(rawPub)]);
      return `ssh-ed25519 ${blob.toString('base64')} ${comment}`;
    },
  };
}
