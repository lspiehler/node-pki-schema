import { createPrivateKey, KeyObject, type AsymmetricKeyDetails } from 'node:crypto';
import { types } from 'node:util';
import { Refusal } from './errors.ts';
import { checkChoice, checkFields, shown } from './checks.ts';
import {
  checkKeyDer,
  MAX_RSA_BITS,
  MIN_RSA_BITS,
  readKeyBlock,
  SUPPORTED_KEYS,
  type KeyType,
} from './key-encryption.ts';

/** The key types, by OpenSSL's names */
export type KeyAlgorithm =
  | { algorithm: 'RSA'; bits: number }
  | { algorithm: 'EC'; curve: 'P-256' | 'P-384' | 'P-521' }
  | { algorithm: 'ED25519' }
  | { algorithm: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' };

export type GenerateKeyOptions = KeyAlgorithm & {
  /** encrypts the private key (PKCS#8, AES-256-CBC); left out, the key is written unencrypted */
  passphrase?: string;
  signal?: AbortSignal;
};

/** A private key to use: PEM, and its passphrase when it is encrypted */
export interface KeyReference {
  pem: string;
  passphrase?: string;
}

export interface PublicKeyOptions {
  key: KeyReference;
  signal?: AbortSignal;
}

export const CURVES: readonly string[] = ['P-256', 'P-384', 'P-521'];
export const ML_DSA: readonly string[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

/** The RSA key sizes generate takes, in bits */
export { MAX_RSA_BITS, MIN_RSA_BITS };

/** OpenSSL reads at most 1024 bytes of a passphrase, so a longer one makes a key it can't open again */
export const MAX_PASSPHRASE_BYTES = 1024;

/** The key generate's options ask for, refusing a field that doesn't apply to the algorithm */
export function checkKeyAlgorithm(step: string, options: unknown): KeyAlgorithm {
  const fields = checkFields(step, 'options', options, ['algorithm', 'bits', 'curve', 'passphrase', 'signal']);
  const algorithm = fields.algorithm;
  const only = (field: 'bits' | 'curve' | undefined) => {
    for (const other of ['bits', 'curve'] as const) {
      if (other !== field && fields[other] !== undefined) {
        throw new Refusal(step, `${other} doesn't apply to ${shown(algorithm)} keys; leave it out`);
      }
    }
  };
  if (algorithm === 'RSA') {
    only('bits');
    const bits = fields.bits;
    if (!Number.isInteger(bits) || (bits as number) < MIN_RSA_BITS || (bits as number) > MAX_RSA_BITS) {
      throw new Refusal(step, `bits must be a whole number from ${MIN_RSA_BITS} to ${MAX_RSA_BITS}, such as 3072`);
    }
    return { algorithm, bits: bits as number };
  }
  if (algorithm === 'EC') {
    only('curve');
    if (typeof fields.curve !== 'string' || !CURVES.includes(fields.curve)) {
      throw new Refusal(step, `curve must be ${CURVES.join(', ')}`);
    }
    return { algorithm, curve: fields.curve as 'P-256' | 'P-384' | 'P-521' };
  }
  if (algorithm === 'ED25519' || (typeof algorithm === 'string' && ML_DSA.includes(algorithm))) {
    only(undefined);
    return { algorithm } as KeyAlgorithm;
  }
  throw new Refusal(
    step,
    `algorithm "${shown(algorithm)}" isn't supported; use RSA, EC, ED25519, ${ML_DSA.join(', ')}`,
  );
}

/** Refuses anything but a passphrase OpenSSL can read back */
export function checkPassphrase(step: string, path: string, value: unknown): asserts value is string {
  if (typeof value !== 'string' || value === '' || value.includes('\0') || !value.isWellFormed()) {
    throw new Refusal(step, `${path} must be a non-empty string`);
  }
  if (Buffer.byteLength(value) > MAX_PASSPHRASE_BYTES) {
    throw new Refusal(
      step,
      `${path} is longer than ${MAX_PASSPHRASE_BYTES} bytes, more than OpenSSL reads; use a shorter one`,
    );
  }
}

/**
 * A private key as checked. `der` holds exactly the bytes checked, and `block` or `pem` is PEM written from them:
 * read only these, never the caller's text, which OpenSSL could read differently. node:crypto decrypts an encrypted
 * key; to use OpenSSL, give it a key written from the KeyObject node:crypto made (ADR 0004). An unencrypted key is
 * also read by Node, so a bad key fails the same way everywhere.
 */
export type CheckedKey =
  | {
      encrypted: true;
      type: KeyType;
      /** an encrypted PKCS#8 key's EncryptedPrivateKeyInfo, or a traditional key's ciphertext */
      der: Buffer;
      /**
       * the key as PEM, from its BEGIN line to its END line, written from `der`: for node:crypto only. OpenSSL never
       * gets a key the caller encrypted, since a traditionally encrypted key's plaintext can't be checked (ADR 0004)
       */
      block: string;
      passphrase: string;
    }
  | {
      encrypted: false;
      type: KeyType;
      der: Buffer;
      /** the key as PEM, from its BEGIN line to its END line, written from `der` */
      pem: string;
      keyObject: KeyObject;
    };

export function checkKeyReference(step: string, path: string, key: unknown): CheckedKey {
  const fields = checkFields(step, path, key, ['pem', 'passphrase']);
  // read strictly, and costed if it is encrypted, before anything decrypts it
  const { type, encrypted, der, block } = readKeyBlock(step, `${path}.pem`, fields.pem);
  // OpenSSL ignores a passphrase for a key that isn't encrypted, and can't ask for one it lacks
  if (encrypted && fields.passphrase === undefined) {
    throw new Refusal(step, `${path}.pem is encrypted; give its passphrase as ${path}.passphrase`);
  }
  if (!encrypted && fields.passphrase !== undefined) {
    throw new Refusal(step, `${path}.pem isn't encrypted; leave ${path}.passphrase out`);
  }
  if (encrypted) {
    checkPassphrase(step, `${path}.passphrase`, fields.passphrase);
    return { encrypted, type, der, block, passphrase: fields.passphrase };
  }
  let keyObject: KeyObject;
  try {
    keyObject = createPrivateKey({ key: der, format: 'der', type });
  } catch (cause) {
    // the code only, and no cause: node:crypto's message can quote the key
    throw new Refusal(
      step,
      `${path}.pem couldn't be read as a private key (${errorCode(cause)}); give one private key in PEM form`,
    );
  }
  return { encrypted, type, der, pem: block, keyObject };
}

/**
 * The private key a checked key holds, opened by node:crypto: an encrypted key from exactly what was checked and costed
 * (a PKCS#8 key from its DER, a traditionally encrypted key from the PEM written from its bytes), so OpenSSL never
 * decrypts a key the caller encrypted (ADR 0004). Every way decrypting fails is one refusal, which names node:crypto's
 * code and never its message (which can quote the key): a wrong passphrase leaves valid padding about one time in 300
 * and then fails as a key node:crypto can't read, so a text per code would mislead. Every key, encrypted or not, is
 * then written as PKCS#8, as a consumer writes it for OpenSSL or to sign: node:crypto opens some keys it can't write
 * (an EC key with a one-byte public key, an RSA-PSS key restricted to MD5), and those are refused here, the same way.
 */
export function openCheckedKey(step: string, path: string, key: CheckedKey): KeyObject {
  const given = snapshotCheckedKey(key);
  if (given === undefined) {
    throw new Refusal(step, `${path} must be a key checkKeyReference returned; give its result as it is`);
  }
  let opened: KeyObject;
  try {
    opened = !given.encrypted
      ? given.keyObject
      : given.type === 'pkcs8'
        ? createPrivateKey({ key: given.der, format: 'der', type: 'pkcs8', passphrase: given.passphrase })
        : createPrivateKey({ key: given.block, format: 'pem', passphrase: given.passphrase });
  } catch (cause) {
    throw new Refusal(
      step,
      `${path}.pem couldn't be read with ${path}.passphrase (${errorCode(cause)}); check the passphrase, and ${SUPPORTED_KEYS}`,
    );
  }
  let written: Buffer;
  try {
    const exported: unknown = opened.export({ type: 'pkcs8', format: 'der' });
    if (!Buffer.isBuffer(exported)) throw new TypeError('not bytes');
    written = Buffer.from(exported);
  } catch (cause) {
    throw new Refusal(
      step,
      `node:crypto opened ${path}.pem but can't write its key (${errorCode(cause)}), so it can't be used here; ${SUPPORTED_KEYS} as OpenSSL writes it`,
    );
  }
  // what node:crypto wrote is held to what an unencrypted key is held to before it is read: an encrypted key's reading
  // was paid for already, within the cost cap and MAX_KEY_PEM_BYTES (ADR 0004), but a key that can't sign here is
  // still refused, and an unencrypted one is checked as what node:crypto made of it, which is what a consumer uses
  checkKeyDer(step, `${path}.pem`, 'pkcs8', written);
  // the key given back is opened from the bytes just checked, so it is the key checked whatever object was given
  try {
    return createPrivateKey({ key: written, format: 'der', type: 'pkcs8' });
  } catch (cause) {
    throw new Refusal(
      step,
      `node:crypto opened ${path}.pem but can't write its key (${errorCode(cause)}), so it can't be used here; ${SUPPORTED_KEYS} as OpenSSL writes it`,
    );
  }
}

/**
 * node:crypto's code for an error, never its message, which can quote the key. A code is shown only as node:crypto
 * writes one (ERR_OSSL_BAD_DECRYPT); anything else, or a code that can't be read, is 'error'. For a consumer's own
 * refusals around node:crypto calls, so each shows codes the same way
 */
export function errorCode(cause: unknown): string {
  try {
    const given = (cause as { code?: unknown } | null)?.code;
    // without the m flag, $ matches only at the very end in JavaScript, never before a final line terminator
    return typeof given === 'string' && /^[A-Z0-9_]{1,64}$/.test(given) ? given : 'error';
  } catch {
    return 'error';
  }
}

/** What openCheckedKey reads of a CheckedKey */
type GivenKey =
  | { encrypted: false; keyObject: KeyObject }
  | { encrypted: true; type: 'pkcs8'; der: Buffer; passphrase: string }
  | { encrypted: true; type: 'pkcs1' | 'sec1'; block: string; passphrase: string };

/**
 * The fields of what checkKeyReference returned, each read once inside one try and copied, for a caller without the
 * types: a getter that throws, or answers differently each time it is read, or a field of the wrong kind gives
 * undefined, never a TypeError or a value read after it was checked
 */
function snapshotCheckedKey(key: unknown): GivenKey | undefined {
  try {
    if (typeof key !== 'object' || key === null) return undefined;
    const fields = key as Record<string, unknown>;
    const encrypted = fields.encrypted;
    if (encrypted === false) {
      const keyObject = fields.keyObject;
      // the type read with KeyObject's own getter, which reads node:crypto's key: a look-alike can't answer it
      // a Proxy is refused first, as checkSignal refuses one: its get trap could answer the getter's own reads
      if (
        types.isProxy(keyObject) ||
        !(keyObject instanceof KeyObject) ||
        Reflect.get(KeyObject.prototype, 'type', keyObject) !== 'private'
      ) {
        return undefined;
      }
      return { encrypted, keyObject };
    }
    if (encrypted !== true) return undefined;
    const type = fields.type;
    const passphrase = fields.passphrase;
    if (typeof passphrase !== 'string') return undefined;
    if (type === 'pkcs8') {
      const der = fields.der;
      if (!Buffer.isBuffer(der)) return undefined;
      return { encrypted, type, der: Buffer.from(der), passphrase };
    }
    if (type !== 'pkcs1' && type !== 'sec1') return undefined;
    const block = fields.block;
    if (typeof block !== 'string') return undefined;
    return { encrypted, type, block, passphrase };
  } catch {
    return undefined;
  }
}

/** The hashes a certificate or request can be signed with */
export type Hash = 'sha256' | 'sha384' | 'sha512';

export const HASHES: readonly Hash[] = ['sha256', 'sha384', 'sha512'];

/** Each hash's length in bytes: a PSS salt as long as the hash, and the room PSS needs in the key */
export const HASH_BYTES: Readonly<Record<Hash, number>> = { sha256: 32, sha384: 48, sha512: 64 };

/** RSA signature padding: PKCS #1 v1.5, or PSS */
export type Padding = 'pkcs1' | 'pss';

export const PADDINGS: readonly Padding[] = ['pkcs1', 'pss'];

/** How a certificate or request is signed; each part is refused for a key that can't use it */
export interface SignatureOptions {
  /** default OpenSSL's for the key (sha256 for RSA and EC); only RSA and EC keys sign with a separate hash */
  hash?: Hash;
  /**
   * RSA keys only; default 'pkcs1', and 'pss' for a key restricted to PSS. PSS uses the hash for MGF1 too and a salt
   * as long as the hash, the encodings the CA/Browser Forum allows
   */
  padding?: Padding;
}

export function checkSignatureOptions(step: string, value: unknown): SignatureOptions {
  if (value === undefined) return {};
  const fields = checkFields(step, 'signature', value, ['hash', 'padding']);
  const hash =
    fields.hash === undefined ? undefined : checkChoice(step, 'signature.hash', fields.hash, HASHES, 'sha256');
  const padding =
    fields.padding === undefined ? undefined : checkChoice(step, 'signature.padding', fields.padding, PADDINGS, 'pss');
  return { ...(hash === undefined ? {} : { hash }), ...(padding === undefined ? {} : { padding }) };
}

// the key types that sign with a separate hash; OpenSSL silently ignores -sha256 for the others (EdDSA, ML-DSA,
// SLH-DSA, and whatever comes next)
const TAKES_HASH = new Set(['rsa', 'rsa-pss', 'ec']);

/** What Node says about a signing key's public key: asymmetricKeyType and its details. type is undefined when Node can't read it */
export interface PublicKeyDetails {
  type: string | undefined;
  details: AsymmetricKeyDetails;
}

/** The hash RSA and EC keys sign with when signature.hash is left out: OpenSSL's default for both, whatever the curve */
export const DEFAULT_HASH: Hash = 'sha256';

/**
 * How the signature is made, once the options are checked against the key. hashGiven and paddingGiven say the
 * caller asked for them, which cert3 passes on to OpenSSL only then; the encoding is the same either way.
 * - pkcs1: an RSA key, PKCS #1 v1.5 with this hash
 * - ecdsa: an EC key, ECDSA with this hash
 * - pss: RSA-PSS with this hash for the message and MGF1, a salt as long as the hash and trailer field 1. key says
 *   where PSS comes from: an RSA key with padding 'pss', a key restricted to PSS without parameters, or one whose
 *   own parameters (already checked to be these) decide the encoding
 * - pure: any other key, which signs without a separate hash (EdDSA, ML-DSA); type is Node's name for it, if known
 */
export type SignatureChoice =
  | { scheme: 'pkcs1'; hash: Hash; hashGiven: boolean; paddingGiven: boolean }
  | { scheme: 'ecdsa'; hash: Hash; hashGiven: boolean }
  | { scheme: 'pss'; hash: Hash; key: 'rsa' | 'restricted' | 'restrictedWithParameters' }
  | { scheme: 'pure'; type: string | undefined };

/** Refuses what the key can't do, instead of letting the signer ignore or fail on it */
export function chooseSignature(step: string, signature: SignatureOptions, key: PublicKeyDetails): SignatureChoice {
  const { hash, padding } = signature;
  const { type, details } = key;
  const named = type === undefined ? 'another type' : `a ${type} key`;
  if (hash !== undefined && (type === undefined || !TAKES_HASH.has(type))) {
    throw new Refusal(
      step,
      `signature.hash applies only to RSA and EC keys, and this is ${named}, which signs without a separate hash; leave signature.hash out`,
    );
  }
  if (padding !== undefined && type !== 'rsa' && type !== 'rsa-pss') {
    throw new Refusal(
      step,
      `signature.padding applies only to RSA keys, and this is ${named}; leave signature.padding out`,
    );
  }
  if (type === 'rsa-pss') return restricted(step, hash, padding, details);
  if (padding === 'pss') {
    const pssHash = hash ?? DEFAULT_HASH;
    checkRoomForPss(step, pssHash, hash !== undefined, details.modulusLength);
    return { scheme: 'pss', hash: pssHash, key: 'rsa' };
  }
  if (type === 'rsa')
    return {
      scheme: 'pkcs1',
      hash: hash ?? DEFAULT_HASH,
      hashGiven: hash !== undefined,
      paddingGiven: padding === 'pkcs1',
    };
  if (type === 'ec') return { scheme: 'ecdsa', hash: hash ?? DEFAULT_HASH, hashGiven: hash !== undefined };
  return { scheme: 'pure', type };
}

/**
 * A key restricted to PSS signs with the parameters it holds, so they must be an encoding the CA/Browser Forum
 * allows: one of the hashes for both the message and MGF1, and a salt as long as the hash. A key without parameters
 * signs like any RSA key with padding 'pss'.
 */
function restricted(
  step: string,
  hash: Hash | undefined,
  padding: Padding | undefined,
  details: AsymmetricKeyDetails,
): SignatureChoice {
  if (padding === 'pkcs1') {
    throw new Refusal(
      step,
      "signature.padding 'pkcs1' can't be used with this RSA key, which is restricted to PSS signatures; leave signature.padding out, or use 'pss'",
    );
  }
  const { hashAlgorithm, mgf1HashAlgorithm, saltLength } = details;
  // a key without parameters has none of the three; one with only some is checked like any other parameters
  if (hashAlgorithm === undefined && mgf1HashAlgorithm === undefined && saltLength === undefined) {
    const pssHash = hash ?? DEFAULT_HASH;
    checkRoomForPss(step, pssHash, hash !== undefined, details.modulusLength);
    return { scheme: 'pss', hash: pssHash, key: 'restricted' };
  }
  const own = HASHES.find((candidate) => candidate === hashAlgorithm);
  if (own === undefined || mgf1HashAlgorithm !== own || saltLength !== HASH_BYTES[own]) {
    throw new Refusal(
      step,
      `this RSA-PSS key is restricted to ${hashAlgorithm ?? 'unknown'} with MGF1 ${mgf1HashAlgorithm ?? 'unknown'} and a ${saltLength ?? 'unknown'}-byte salt, which isn't an encoding the CA/Browser Forum allows; use an RSA key, or one restricted to sha256, sha384 or sha512 for both with a salt as long as the hash`,
    );
  }
  if (hash !== undefined && hash !== own) {
    throw new Refusal(step, `this RSA-PSS key is restricted to ${own}; use signature.hash '${own}', or leave it out`);
  }
  checkRoomForPss(step, own, false, details.modulusLength);
  return { scheme: 'pss', hash: own, key: 'restrictedWithParameters' };
}

/**
 * PSS needs the hash twice and two bytes more in the key's encoded message (RFC 8017 9.1.1). `chosen` says the hash
 * came from signature.hash, so a shorter one is a fix; otherwise it is the default or the key's own.
 */
function checkRoomForPss(step: string, hash: Hash, chosen: boolean, modulusLength: number | undefined): void {
  if (modulusLength === undefined) return;
  const bytes = Math.ceil((modulusLength - 1) / 8);
  if (bytes >= 2 * HASH_BYTES[hash] + 2) return;
  throw new Refusal(
    step,
    chosen
      ? `signature.hash ${hash} is too long for PSS with this ${modulusLength}-bit RSA key; use a shorter signature.hash, or a key of 2048 bits or more`
      : `this ${modulusLength}-bit RSA key is too small for PSS with ${hash}; use a key of 2048 bits or more`,
  );
}
