import crypto from 'node:crypto';
import fs from 'node:fs';
import util from 'node:util';
import { normalizeAllowedHosts } from './secret-handle.js';

const KEYRING_KEYS_SYMBOL = Symbol('glassgate.root_keyring_keys');

const NONCE_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const DEK_LENGTH = 32;
const WRAPPED_DEK_LENGTH = DEK_LENGTH + AUTH_TAG_LENGTH;

export interface EnvelopeCiphertext {
  keyVersion: number;
  wrappedDek: Buffer;
  dekNonce: Buffer;
  ciphertext: Buffer;
  dataNonce: Buffer;
  authTag: Buffer;
  allowedHosts?: string[];
}

function isDegenerateKey(buf: Buffer): boolean {
  if (buf.length === 0) return true;
  const first = buf[0];
  for (let i = 1; i < buf.length; i++) {
    if (buf[i] !== first) return false;
  }
  return true;
}

/**
 * Strictly parses a 256-bit (32-byte) root wrapping key from 64-char hex or
 * canonical base64 / base64url. Rejects malformed encodings (preventing Node's
 * permissive base64 decoder from silently stripping garbage characters) and
 * rejects degenerate keys (all-zero or single repeated byte).
 */
export function parseRootKey(rootKeyHexOrBase64: string): Buffer {
  const trimmed = rootKeyHexOrBase64.trim();
  let buf: Buffer;

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    buf = Buffer.from(trimmed, 'hex');
  } else if (/^[A-Za-z0-9+/]{43}=?$/.test(trimmed)) {
    buf = Buffer.from(trimmed, 'base64');
    const canonical = buf.toString('base64').replace(/=+$/, '');
    if (canonical !== trimmed.replace(/=+$/, '')) {
      buf.fill(0);
      throw new Error('GLASSGATE_ROOT_WRAPPING_KEY contains non-canonical base64 padding bits');
    }
  } else if (/^[A-Za-z0-9_-]{43}=?$/.test(trimmed)) {
    const std = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    buf = Buffer.from(std, 'base64');
    const canonical = buf.toString('base64').replace(/=+$/, '');
    if (canonical !== std.replace(/=+$/, '')) {
      buf.fill(0);
      throw new Error('GLASSGATE_ROOT_WRAPPING_KEY contains non-canonical base64url padding bits');
    }
  } else {
    throw new Error(
      'GLASSGATE_ROOT_WRAPPING_KEY must be a valid 32-byte (256-bit) hex (64 chars) or canonical base64 (43-44 chars) key',
    );
  }

  if (buf.length !== 32) {
    buf.fill(0);
    throw new Error('GLASSGATE_ROOT_WRAPPING_KEY must be a 32-byte (256-bit) key');
  }

  if (isDegenerateKey(buf)) {
    buf.fill(0);
    throw new Error('GLASSGATE_ROOT_WRAPPING_KEY must not be an all-zero or degenerate repeated-byte key');
  }

  return buf;
}

/**
 * Non-serializable versioned root wrapping keyring supporting zero-downtime key rotation.
 * Holds 256-bit key Buffers keyed by positive integer version; highest version is active
 * for new encryptions and re-wraps while older versions remain available for decryption.
 */
export class RootKeyring {
  private readonly [KEYRING_KEYS_SYMBOL]: Map<number, Buffer>;
  public readonly activeVersion: number;
  private disposed = false;

  constructor(entries: ReadonlyArray<{ version: number; key: string | Buffer }>, activeVersion?: number) {
    if (!entries.length) {
      throw new Error('RootKeyring requires at least one key entry');
    }
    const map = new Map<number, Buffer>();
    try {
      for (const entry of entries) {
        if (!Number.isInteger(entry.version) || entry.version < 1) {
          throw new Error(`Invalid root key version: ${String(entry.version)}`);
        }
        if (map.has(entry.version)) {
          throw new Error(`Duplicate root key version: ${entry.version}`);
        }
        let keyBuf: Buffer;
        if (Buffer.isBuffer(entry.key)) {
          if (entry.key.length !== 32 || isDegenerateKey(entry.key)) {
            throw new Error(`Root key v${entry.version} must be a non-degenerate 32-byte key`);
          }
          keyBuf = Buffer.from(entry.key);
        } else {
          keyBuf = parseRootKey(entry.key);
        }
        map.set(entry.version, keyBuf);
      }
    } catch (err) {
      for (const buf of map.values()) buf.fill(0);
      throw err;
    }

    const sortedVersions = Array.from(map.keys()).sort((a, b) => b - a);
    const resolvedActive = activeVersion ?? sortedVersions[0]!;
    if (!map.has(resolvedActive)) {
      for (const buf of map.values()) buf.fill(0);
      throw new Error(`Active root key version ${resolvedActive} is not present in keyring`);
    }

    this[KEYRING_KEYS_SYMBOL] = map;
    this.activeVersion = resolvedActive;
  }

  versions(): number[] {
    return Array.from(this[KEYRING_KEYS_SYMBOL].keys()).sort((a, b) => b - a);
  }

  hasVersion(version: number): boolean {
    return !this.disposed && this[KEYRING_KEYS_SYMBOL].has(version);
  }

  withKey<T>(version: number, fn: (key: Buffer) => T): T {
    if (this.disposed) {
      throw new Error('RootKeyring has been disposed');
    }
    const key = this[KEYRING_KEYS_SYMBOL].get(version);
    if (!key) {
      throw new Error(`Unknown root wrapping key version v${version} (loaded: ${this.versions().map((v) => `v${v}`).join(', ')})`);
    }
    return fn(key);
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    for (const buf of this[KEYRING_KEYS_SYMBOL].values()) {
      buf.fill(0);
    }
    this[KEYRING_KEYS_SYMBOL].clear();
  }

  toJSON(): string {
    return `[REDACTED:RootKeyring(active=v${this.activeVersion},versions=${this.versions().join(',')})]`;
  }

  toString(): string {
    return this.toJSON();
  }

  [util.inspect.custom](): string {
    return this.toJSON();
  }
}

/**
 * Parses a versioned keyring string ("2:<key2>,1:<key1>") or single key string (version 1).
 */
export function parseRootKeyring(spec: {
  singleKey?: string;
  versionedKeys?: string;
}): RootKeyring {
  const versioned = spec.versionedKeys?.trim();
  if (versioned) {
    const entries: Array<{ version: number; key: string }> = [];
    for (const rawPart of versioned.split(',')) {
      const part = rawPart.trim();
      if (!part) continue;
      const sep = part.indexOf(':');
      if (sep <= 0) {
        throw new Error('GLASSGATE_ROOT_WRAPPING_KEYS entries must use "<version>:<key>" format');
      }
      const verStr = part.slice(0, sep).trim();
      const keyStr = part.slice(sep + 1).trim();
      if (!/^[1-9]\d*$/.test(verStr)) {
        throw new Error(`Invalid version "${verStr}" in GLASSGATE_ROOT_WRAPPING_KEYS`);
      }
      entries.push({ version: Number(verStr), key: keyStr });
    }
    return new RootKeyring(entries);
  }

  const single = spec.singleKey?.trim();
  if (single) {
    return new RootKeyring([{ version: 1, key: single }], 1);
  }

  throw new Error('No root wrapping key configured');
}

function readSecretFile(filePath: string, label: string): string {
  const trimmedPath = filePath.trim();
  if (!trimmedPath) {
    throw new Error(`${label} is empty`);
  }
  const content = fs.readFileSync(trimmedPath, 'utf8').trim();
  if (!content) {
    throw new Error(`${label} (${trimmedPath}) is empty`);
  }
  return content;
}

/**
 * Loads a RootKeyring from environment variables or Docker secret files.
 * Precedence:
 *  1. GLASSGATE_ROOT_WRAPPING_KEYS_FILE
 *  2. GLASSGATE_ROOT_WRAPPING_KEYS
 *  3. GLASSGATE_ROOT_WRAPPING_KEY_FILE
 *  4. GLASSGATE_ROOT_WRAPPING_KEY
 * Returns undefined only if none are set; throws immediately if configured but invalid.
 */
export function loadRootKeyringFromEnv(env: NodeJS.ProcessEnv = process.env): RootKeyring | undefined {
  const versionedFile = env.GLASSGATE_ROOT_WRAPPING_KEYS_FILE?.trim();
  if (versionedFile) {
    return parseRootKeyring({
      versionedKeys: readSecretFile(versionedFile, 'GLASSGATE_ROOT_WRAPPING_KEYS_FILE'),
    });
  }
  const versioned = env.GLASSGATE_ROOT_WRAPPING_KEYS?.trim();
  if (versioned) {
    return parseRootKeyring({ versionedKeys: versioned });
  }
  const singleFile = env.GLASSGATE_ROOT_WRAPPING_KEY_FILE?.trim();
  if (singleFile) {
    return parseRootKeyring({
      singleKey: readSecretFile(singleFile, 'GLASSGATE_ROOT_WRAPPING_KEY_FILE'),
    });
  }
  const single = env.GLASSGATE_ROOT_WRAPPING_KEY?.trim();
  if (single) {
    return parseRootKeyring({ singleKey: single });
  }
  return undefined;
}

function buildAad(
  workspaceId: string,
  credentialRefId: string,
  keyVersion: number,
  allowedHosts?: readonly string[],
): Buffer {
  const canonicalHosts = normalizeAllowedHosts(allowedHosts);
  const hostSuffix = canonicalHosts.length > 0 ? `:hosts=${canonicalHosts.join(',')}` : '';
  return Buffer.from(
    `glassgate:cred:v1:${workspaceId}:${credentialRefId}:${keyVersion}${hostSuffix}`,
    'utf8',
  );
}

function encryptWithRootKeyBuffer(params: {
  rootKey: Buffer;
  workspaceId: string;
  credentialRefId: string;
  plaintext: string;
  keyVersion: number;
  canonicalHosts: string[];
}): EnvelopeCiphertext {
  const aad = buildAad(params.workspaceId, params.credentialRefId, params.keyVersion, params.canonicalHosts);

  // Per-credential random 256-bit DEK
  const dek = crypto.randomBytes(DEK_LENGTH);
  try {
    const dataNonce = crypto.randomBytes(NONCE_LENGTH);
    const dataCipher = crypto.createCipheriv('aes-256-gcm', dek, dataNonce, { authTagLength: AUTH_TAG_LENGTH });
    dataCipher.setAAD(aad);
    const ciphertext = Buffer.concat([dataCipher.update(params.plaintext, 'utf8'), dataCipher.final()]);
    const authTag = dataCipher.getAuthTag();

    // Wrap DEK with root key + same AAD
    const dekNonce = crypto.randomBytes(NONCE_LENGTH);
    const wrapCipher = crypto.createCipheriv('aes-256-gcm', params.rootKey, dekNonce, {
      authTagLength: AUTH_TAG_LENGTH,
    });
    wrapCipher.setAAD(aad);
    const wrapped = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapTag = wrapCipher.getAuthTag();

    return {
      keyVersion: params.keyVersion,
      wrappedDek: Buffer.concat([wrapped, wrapTag]),
      dekNonce,
      ciphertext,
      dataNonce,
      authTag,
      allowedHosts: params.canonicalHosts,
    };
  } finally {
    dek.fill(0);
  }
}

function decryptWithRootKeyBuffer(params: {
  rootKey: Buffer;
  workspaceId: string;
  credentialRefId: string;
  envelope: EnvelopeCiphertext;
  allowedHosts?: readonly string[];
}): string {
  if (params.envelope.dekNonce.length !== NONCE_LENGTH) {
    throw new Error('Invalid DEK nonce length');
  }
  if (params.envelope.dataNonce.length !== NONCE_LENGTH) {
    throw new Error('Invalid data nonce length');
  }
  if (params.envelope.authTag.length !== AUTH_TAG_LENGTH) {
    throw new Error('Invalid authentication tag length');
  }
  const wrappedBuf = params.envelope.wrappedDek;
  if (wrappedBuf.length !== WRAPPED_DEK_LENGTH) {
    throw new Error('Invalid wrapped DEK length');
  }

  const hosts = params.allowedHosts ?? params.envelope.allowedHosts;
  const aad = buildAad(params.workspaceId, params.credentialRefId, params.envelope.keyVersion, hosts);

  const wrappedCipher = wrappedBuf.subarray(0, DEK_LENGTH);
  const wrapTag = wrappedBuf.subarray(DEK_LENGTH);

  const unwrapDecipher = crypto.createDecipheriv('aes-256-gcm', params.rootKey, params.envelope.dekNonce, {
    authTagLength: AUTH_TAG_LENGTH,
  });
  unwrapDecipher.setAAD(aad);
  unwrapDecipher.setAuthTag(wrapTag);
  const dek = Buffer.concat([unwrapDecipher.update(wrappedCipher), unwrapDecipher.final()]);

  try {
    const dataDecipher = crypto.createDecipheriv('aes-256-gcm', dek, params.envelope.dataNonce, {
      authTagLength: AUTH_TAG_LENGTH,
    });
    dataDecipher.setAAD(aad);
    dataDecipher.setAuthTag(params.envelope.authTag);
    const plain = Buffer.concat([
      dataDecipher.update(params.envelope.ciphertext),
      dataDecipher.final(),
    ]);
    return plain.toString('utf8');
  } finally {
    dek.fill(0);
  }
}

export function encryptEnvelopeSecret(params: {
  rootWrappingKey?: string;
  keyring?: RootKeyring;
  workspaceId: string;
  credentialRefId: string;
  plaintext: string;
  keyVersion?: number;
  allowedHosts?: readonly string[];
}): EnvelopeCiphertext {
  const canonicalHosts = normalizeAllowedHosts(params.allowedHosts);

  if (params.keyring) {
    const keyVersion = params.keyVersion ?? params.keyring.activeVersion;
    return params.keyring.withKey(keyVersion, (rootKey) =>
      encryptWithRootKeyBuffer({
        rootKey,
        workspaceId: params.workspaceId,
        credentialRefId: params.credentialRefId,
        plaintext: params.plaintext,
        keyVersion,
        canonicalHosts,
      }),
    );
  }

  if (!params.rootWrappingKey) {
    throw new Error('Either keyring or rootWrappingKey must be provided');
  }
  const keyVersion = params.keyVersion ?? 1;
  const rootKey = parseRootKey(params.rootWrappingKey);
  try {
    return encryptWithRootKeyBuffer({
      rootKey,
      workspaceId: params.workspaceId,
      credentialRefId: params.credentialRefId,
      plaintext: params.plaintext,
      keyVersion,
      canonicalHosts,
    });
  } finally {
    rootKey.fill(0);
  }
}

export function decryptEnvelopeSecret(params: {
  rootWrappingKey?: string;
  keyring?: RootKeyring;
  workspaceId: string;
  credentialRefId: string;
  envelope: EnvelopeCiphertext;
  allowedHosts?: readonly string[];
}): string {
  if (params.keyring) {
    return params.keyring.withKey(params.envelope.keyVersion, (rootKey) =>
      decryptWithRootKeyBuffer({
        rootKey,
        workspaceId: params.workspaceId,
        credentialRefId: params.credentialRefId,
        envelope: params.envelope,
        allowedHosts: params.allowedHosts,
      }),
    );
  }

  if (!params.rootWrappingKey) {
    throw new Error('Either keyring or rootWrappingKey must be provided');
  }
  const rootKey = parseRootKey(params.rootWrappingKey);
  try {
    return decryptWithRootKeyBuffer({
      rootKey,
      workspaceId: params.workspaceId,
      credentialRefId: params.credentialRefId,
      envelope: params.envelope,
      allowedHosts: params.allowedHosts,
    });
  } finally {
    rootKey.fill(0);
  }
}

/**
 * Re-encrypts an existing envelope under the keyring's active version with a fresh DEK and nonces.
 * Preserves workspaceId, credentialRefId, and allowedHosts AAD binding.
 */
export function rewrapEnvelopeSecret(params: {
  keyring: RootKeyring;
  workspaceId: string;
  credentialRefId: string;
  envelope: EnvelopeCiphertext;
  allowedHosts?: readonly string[];
  force?: boolean;
}): { rotated: boolean; envelope: EnvelopeCiphertext } {
  const hosts = normalizeAllowedHosts(params.allowedHosts ?? params.envelope.allowedHosts);
  if (!params.force && params.envelope.keyVersion === params.keyring.activeVersion) {
    return { rotated: false, envelope: params.envelope };
  }
  const plaintext = decryptEnvelopeSecret({
    keyring: params.keyring,
    workspaceId: params.workspaceId,
    credentialRefId: params.credentialRefId,
    envelope: params.envelope,
    allowedHosts: hosts,
  });
  const nextEnvelope = encryptEnvelopeSecret({
    keyring: params.keyring,
    workspaceId: params.workspaceId,
    credentialRefId: params.credentialRefId,
    plaintext,
    keyVersion: params.keyring.activeVersion,
    allowedHosts: hosts,
  });
  return { rotated: true, envelope: nextEnvelope };
}
