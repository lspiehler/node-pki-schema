// A private key's PEM block, read strictly, and what decrypting it costs (ADR 0004). The bytes checked here are the
// only bytes anything reads: the caller's text never reaches OpenSSL or node:crypto, which read PEM their own way
// (header lines, NUL bytes, control bytes after the dashes, lines longer than their buffer), so a key can't be
// checked one way and decrypted another. How long an encrypted PKCS#8 key takes to decrypt is set by the key itself
// (its iterations, its hash, its scrypt N, r and p), and node:crypto's createPrivateKey blocks the event loop while
// it runs, so a key that asks for too much work is refused before anything decrypts it.
//
// The contract for consumers: node:crypto decrypts every encrypted key, and OpenSSL never decrypts one the caller
// encrypted. A traditionally encrypted key's body is ciphertext, so its plaintext can't be checked here: OpenSSL
// would decrypt it and then read whatever it holds, a costly EncryptedPrivateKeyInfo among them, with no cap.
// node:crypto refuses that nested shape before deriving anything. A consumer that needs OpenSSL gives it a key it
// wrote itself from the KeyObject node:crypto made.
import { Refusal } from './errors.ts';

/**
 * The most PBKDF2 or PKCS#12 iterations an encrypted key may ask for: over three times OWASP's 600,000 for
 * PBKDF2-SHA256. OpenSSL writes 2048.
 */
export const MAX_KEY_ITERATIONS = 2_000_000n;

/**
 * The most work an encrypted key's PBKDF2 or PKCS#12 derivation may ask for, counted in iterations of HMAC-SHA256: its
 * iterations times how much slower its hash is. It decides for SHA-384, SHA-512 and PKCS#12; the iteration cap bounds
 * the rest. About 0.6 s at most on a 3.1 GHz Xeon E-2324G (ADR 0004 has the measurements).
 */
export const MAX_KEY_WORK = 4_000_000n;

/**
 * The most scrypt work, N × r × p, an encrypted key may ask for. OpenSSL limits scrypt's memory (128 × N × r bytes,
 * 32 MiB), not its time: p repeats the work p times, so N = 2^17, r = 1, p = 2^17 fits the memory and takes half an
 * hour.
 */
export const MAX_SCRYPT_WORK = 262_144n;

/** How a key block's DER is read: PKCS#8, or the traditional PKCS#1 (RSA) or SEC1 (EC) */
export type KeyType = 'pkcs8' | 'pkcs1' | 'sec1';

/** A private key's PEM block as read and checked */
export interface KeyBlock {
  type: KeyType;
  encrypted: boolean;
  /** The key's bytes, exactly as checked; a traditionally encrypted key's are its ciphertext */
  der: Buffer;
  /**
   * The key as PEM, written here from `der` (and, for a traditionally encrypted key, its checked DEK-Info). An
   * unencrypted key's may go to OpenSSL; an encrypted key's goes to node:crypto only, never to OpenSSL (see above)
   */
  block: string;
}

const LABELS: Readonly<Record<string, KeyType>> = {
  'PRIVATE KEY': 'pkcs8',
  'ENCRYPTED PRIVATE KEY': 'pkcs8',
  'RSA PRIVATE KEY': 'pkcs1',
  'EC PRIVATE KEY': 'sec1',
};

/** The fix for a key of a type that can't be used: the key types signing takes, which SIGNING_KEY_OIDS lists */
export const SUPPORTED_KEYS = 'give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key';

/** The twelve SLH-DSA parameter sets (FIPS 205), by NIST's identifiers; none takes parameters */
export const SLH_DSA_OIDS = {
  'SLH-DSA-SHA2-128s': '2.16.840.1.101.3.4.3.20',
  'SLH-DSA-SHA2-128f': '2.16.840.1.101.3.4.3.21',
  'SLH-DSA-SHA2-192s': '2.16.840.1.101.3.4.3.22',
  'SLH-DSA-SHA2-192f': '2.16.840.1.101.3.4.3.23',
  'SLH-DSA-SHA2-256s': '2.16.840.1.101.3.4.3.24',
  'SLH-DSA-SHA2-256f': '2.16.840.1.101.3.4.3.25',
  'SLH-DSA-SHAKE-128s': '2.16.840.1.101.3.4.3.26',
  'SLH-DSA-SHAKE-128f': '2.16.840.1.101.3.4.3.27',
  'SLH-DSA-SHAKE-192s': '2.16.840.1.101.3.4.3.28',
  'SLH-DSA-SHAKE-192f': '2.16.840.1.101.3.4.3.29',
  'SLH-DSA-SHAKE-256s': '2.16.840.1.101.3.4.3.30',
  'SLH-DSA-SHAKE-256f': '2.16.840.1.101.3.4.3.31',
} as const;

/** Public key algorithm identifiers (SubjectPublicKeyInfo), by the names a parse result gives the keys */
export const PUBLIC_KEY_OIDS = {
  RSA: '1.2.840.113549.1.1.1',
  'RSA-PSS': '1.2.840.113549.1.1.10',
  EC: '1.2.840.10045.2.1',
  ED25519: '1.3.101.112',
  ED448: '1.3.101.113',
  'ML-DSA-44': '2.16.840.1.101.3.4.3.17',
  'ML-DSA-65': '2.16.840.1.101.3.4.3.18',
  'ML-DSA-87': '2.16.840.1.101.3.4.3.19',
  ...SLH_DSA_OIDS,
} as const;

/**
 * The key algorithms that sign, by name: every one a parse result names. A private key of any other algorithm is
 * refused before anything reads it.
 */
export const SIGNING_KEY_OIDS = PUBLIC_KEY_OIDS;

/** The curves an EC key may be on: the three generate makes. A key on any other, or with explicit numbers, is refused */
export const SIGNING_CURVE_OIDS = {
  'P-256': '1.2.840.10045.3.1.7',
  'P-384': '1.3.132.0.34',
  'P-521': '1.3.132.0.35',
} as const;

const SIGNING_CURVES = 'give a key on P-256, P-384 or P-521';

/**
 * Each curve's order n, and the bytes of its private key (RFC 5915: the octet length of n). A private key is an
 * integer from 1 to n - 1; anything else is no key on the curve, and node:crypto opens some such keys all the same
 */
const CURVE_ORDERS: Readonly<Record<keyof typeof SIGNING_CURVE_OIDS, { n: bigint; bytes: number }>> = {
  'P-256': { n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n, bytes: 32 },
  'P-384': {
    n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
    bytes: 48,
  },
  'P-521': {
    n: 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
    bytes: 66,
  },
};
const KEY_TYPES: readonly string[] = ['pkcs8', 'pkcs1', 'sec1'];

export const MIN_RSA_BITS = 2048;
export const MAX_RSA_BITS = 16384;

/**
 * The most bytes of text read for a key: the largest key OpenSSL writes (an encrypted 16,384-bit RSA key, about 13 KB
 * of PEM) several times over. Every check here takes time that grows with the text; this bounds it, and what
 * node:crypto spends reading a key that passes them.
 */
export const MAX_KEY_PEM_BYTES = 65_536;

/**
 * Names for key algorithms that can't be used here, for the refusal. 1.3.14.3.2.12 is the old DSA identifier that
 * OpenSSL 3.5 still reads as a DSA key; its other DSA aliases (dsa_ameth.c) it refuses in a private key.
 */
const OTHER_KEY_NAMES: Readonly<Record<string, string>> = {
  '1.2.840.113549.1.3.1': 'DH',
  '1.2.840.10046.2.1': 'X9.42 DH',
  '1.2.840.10040.4.1': 'DSA',
  '1.3.14.3.2.12': 'DSA',
  '1.3.101.110': 'X25519',
  '1.3.101.111': 'X448',
};

/** The fix for a key whose encryption can't be read */
const REENCRYPT = 're-encrypt it with openssl pkcs8 -topk8 -v2 aes-256-cbc';
/** The fix for a key whose PEM isn't written as OpenSSL writes it */
const REEXPORT =
  're-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase';
/** The longest base64 line read: OpenSSL writes 64 characters, and RFC 7468 allows 76 */
const MAX_LINE = 76;
/** The longest piece of a line OpenSSL's PEM reader reads at once */
const OPENSSL_LINE = 254;
const HEADERS = 'its only header lines can be Proc-Type: 4,ENCRYPTED and DEK-Info';

type NotPem = (reason: string) => Refusal;

function notPemFor(step: string, path: string): NotPem {
  return (reason) => new Refusal(step, `${path}'s private key isn't PEM as OpenSSL writes it: ${reason}; ${REEXPORT}`);
}

/**
 * Reads the one private key in `pem` strictly and checks what decrypting it costs. `path` names the PEM, such as
 * key.pem. Certificates and other blocks around the key are skipped, as a combined PEM file has them.
 */
export function readKeyBlock(step: string, path: string, pem: unknown): KeyBlock {
  if (typeof pem !== 'string' || !pem.includes('-----BEGIN')) {
    throw new Refusal(step, `${path} must be a private key in PEM form`);
  }
  if (Buffer.byteLength(pem) > MAX_KEY_PEM_BYTES) {
    throw new Refusal(
      step,
      `${path} is longer than the ${count(BigInt(MAX_KEY_PEM_BYTES))} bytes a private key's PEM can be; give the key alone, without other blocks around it`,
    );
  }
  const lines = pem.replace(/^\uFEFF/, '').split('\n');
  // OpenSSL reads a line in pieces of 254 bytes, so a BEGIN line further along a longer line can start a block of its
  // own; nothing decrypts this text, but the count of keys below must be OpenSSL's
  if (lines.some((line) => line.includes('-----BEGIN', 1) && Buffer.byteLength(line) > OPENSSL_LINE)) {
    throw new Refusal(
      step,
      `${path} has a BEGIN line inside a line longer than ${OPENSSL_LINE} bytes; put each PEM block on lines of its own`,
    );
  }
  // spaces and control bytes after the dashes are dropped as OpenSSL drops them, so every block OpenSSL would take
  // as a private key counts
  const begins = lines.flatMap((line, at) => (isPrivateKeyBegin(sanitized(line)) ? [at] : []));
  const [begin] = begins;
  if (begin === undefined) {
    throw new Refusal(step, `${path} must be a private key in PEM form`);
  }
  if (begins.length > 1) {
    throw new Refusal(step, `${path} holds ${begins.length} private keys; give exactly one`);
  }
  const beginLine = sanitized(lines[begin] ?? '');
  const label = beginLine.slice('-----BEGIN '.length, -'-----'.length);
  const type = LABELS[label];
  if (type === undefined) {
    // a key on one line (its line ends written as \n, as spaces, or as CRs) makes the whole key the label: only a
    // label that looks like one is quoted
    const named = /^[A-Z0-9 ]{1,40}$/.test(label) ? `a ${label} block` : 'a block with a label';
    throw new Refusal(
      step,
      `${path} holds ${named}, which can't be read here; give a PKCS#8 key (PRIVATE KEY or ENCRYPTED PRIVATE KEY), or an RSA or EC key, with each line on a line of its own`,
    );
  }
  const endLine = `-----END ${label}-----`;
  const end = lines.findIndex((line, at) => at > begin && sanitized(line) === endLine);
  if (end === -1) {
    throw new Refusal(step, `${path} has no END line for its private key; give the whole key`);
  }
  const notPem = notPemFor(step, path);
  if (trimmed(lines[begin] ?? '') !== beginLine || trimmed(lines[end] ?? '') !== endLine) {
    throw notPem('its BEGIN or END line has more than the label between the dashes');
  }
  const body = lines.slice(begin + 1, end).map(trimmed);
  const dekInfo = type === 'pkcs8' ? undefined : traditionalHeaders(body, notPem);
  const base64 = dekInfo === undefined ? body : body.slice(3);
  if (base64.some((line) => line.includes(':'))) {
    throw notPem(type === 'pkcs8' ? 'a PKCS#8 key has no header lines' : HEADERS);
  }
  // a traditionally encrypted key's body is its ciphertext, not DER
  const der = decoded(base64, dekInfo === undefined, notPem);
  if (label === 'ENCRYPTED PRIVATE KEY') {
    checkCost(step, path, der);
  } else if (dekInfo === undefined && !SHAPES[label]?.fits(whole(der))) {
    // an unencrypted label holds the key itself: an EncryptedPrivateKeyInfo under it would be decrypted, uncapped, by
    // a reader that goes by the DER and is given a passphrase
    throw notPem(`its bytes aren't ${SHAPES[label]?.name ?? 'a key'}, as its label ${label} says`);
  } else if (dekInfo === undefined) {
    checkKeyDer(step, path, type, der);
  }
  const encrypted = label === 'ENCRYPTED PRIVATE KEY' || dekInfo !== undefined;
  return { type, encrypted, der, block: armoured(label, der, dekInfo) };
}

/** What each unencrypted label's DER is, by its first elements' tags */
const SHAPES: Readonly<Record<string, { name: string; fits: (der: Element | undefined) => boolean }>> = {
  // PrivateKeyInfo (OneAsymmetricKey) ::= SEQUENCE { version, privateKeyAlgorithm, privateKey, [0], [1] }
  'PRIVATE KEY': { name: 'a PrivateKeyInfo', fits: (der) => tagsAre(children(der, 3, 5), [0x02, 0x30, 0x04]) },
  // RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, ..., coefficient, otherPrimeInfos OPTIONAL }
  'RSA PRIVATE KEY': {
    name: 'an RSAPrivateKey',
    fits: (der) => tagsAre(children(der, 9, 10), Array<number>(9).fill(0x02)),
  },
  // ECPrivateKey ::= SEQUENCE { version, privateKey OCTET STRING, [0] parameters, [1] publicKey }
  'EC PRIVATE KEY': { name: 'an ECPrivateKey', fits: (der) => tagsAre(children(der, 2, 4), [0x02, 0x04]) },
};

/**
 * Refuses an unencrypted key (PrivateKeyInfo, RSAPrivateKey or ECPrivateKey DER) that can't sign here, or whose reading
 * no cap bounds, before anything reads it: node:crypto takes most of a second over a DH or DSA key with large numbers,
 * and multiplies every prime of a multi-prime RSA key. The algorithm must be one of SIGNING_KEY_OIDS, read from strict
 * DER, so a form another reader takes differently (a high tag, an indefinite or long-form length) is no PrivateKeyInfo.
 * An RSA key has two primes and at most MAX_RSA_BITS, and an EC key a named curve. `path` names the PEM.
 */
export function checkKeyDer(step: string, path: string, type: KeyType, der: Uint8Array): void {
  if (!(der instanceof Uint8Array)) {
    throw new Refusal(step, `${path}'s key must be DER as bytes (a Uint8Array), as readKeyBlock returns it`);
  }
  if (!KEY_TYPES.includes(type)) {
    throw new Refusal(step, `${path}'s key type must be pkcs8, pkcs1 or sec1, as readKeyBlock returns it`);
  }
  const notPem = notPemFor(step, path);
  if (type === 'pkcs1') {
    checkRsaKey(step, path, der, notPem);
    return;
  }
  if (type === 'sec1') {
    checkEcKey(step, path, der, undefined, notPem);
    return;
  }
  const items = children(whole(der), 3, 5);
  const algorithm = children(items?.[1], 1, 2);
  const identifier = oid(algorithm?.[0]);
  if (items === undefined || !tagsAre(items, [0x02, 0x30, 0x04]) || identifier === undefined) {
    throw notPem("its bytes aren't a PrivateKeyInfo, as its label PRIVATE KEY says");
  }
  const name = (Object.keys(SIGNING_KEY_OIDS) as (keyof typeof SIGNING_KEY_OIDS)[]).find(
    (key) => SIGNING_KEY_OIDS[key] === identifier,
  );
  if (name === undefined) {
    const other = OTHER_KEY_NAMES[identifier];
    const described = other === undefined ? `a key of algorithm ${identifier}` : `a ${other} key (${identifier})`;
    throw new Refusal(step, `${path} holds ${described}, which can't be used here; ${SUPPORTED_KEYS}`);
  }
  // FIPS 205 gives SLH-DSA's AlgorithmIdentifier no parameters, and OpenSSL writes none
  if (Object.values<string>(SLH_DSA_OIDS).includes(identifier) && algorithm?.length !== 1) {
    throw notPem('its SLH-DSA algorithm has parameters, which it never takes');
  }
  if (name === 'RSA' || name === 'RSA-PSS') checkRsaKey(step, path, items[2]?.content ?? new Uint8Array(), notPem);
  if (name === 'EC') {
    const curve = namedCurve(step, path, algorithm?.[1], notPem);
    signingCurve(step, path, curve);
    checkEcKey(step, path, items[2]?.content ?? new Uint8Array(), curve, notPem);
  }
}

/**
 * ECPrivateKey ::= SEQUENCE { version, privateKey, [0] parameters OPTIONAL, [1] publicKey OPTIONAL }. Its parameters,
 * when present, are the ones OpenSSL uses, inside a PrivateKeyInfo too, so they are held to the same curves, and must
 * name the curve the PrivateKeyInfo's algorithm (`outer`) names.
 */
function checkEcKey(step: string, path: string, der: Uint8Array, outer: string | undefined, notPem: NotPem): void {
  const items = children(whole(der), 2, 4);
  // version, privateKey, then [0] parameters and [1] publicKey, each at most once and in that order
  const optional =
    items
      ?.slice(2)
      .map((item) => item.tag)
      .join(',') ?? '';
  if (items === undefined || !tagsAre(items, [0x02, 0x04]) || !['', '160', '161', '160,161'].includes(optional)) {
    throw notPem(outer === undefined ? "its bytes aren't an ECPrivateKey" : "its EC key isn't an ECPrivateKey");
  }
  const parameters = items.find((item) => item.tag === 0xa0);
  let curve: string;
  if (parameters === undefined) {
    // inside a PrivateKeyInfo the algorithm names the curve; an ECPrivateKey alone names it here or nowhere
    if (outer === undefined) throw notPem("its EC key doesn't name its curve");
    curve = outer;
  } else {
    curve = namedCurve(step, path, whole(parameters.content), notPem);
    if (outer !== undefined && curve !== outer) {
      throw notPem(`its EC key names the curve ${curve} inside, and its algorithm names ${outer}`);
    }
  }
  checkScalar(step, path, items[1]?.content ?? new Uint8Array(), signingCurve(step, path, curve));
}

/**
 * The private key of an EC key on `curve`: an integer from 1 to n - 1, in at most the curve's bytes once leading
 * zeros are dropped, since some writers add one as if it were a signed INTEGER and node:crypto reads it the same
 */
function checkScalar(step: string, path: string, scalar: Uint8Array, curve: keyof typeof SIGNING_CURVE_OIDS): void {
  const order = CURVE_ORDERS[curve];
  let start = 0;
  while (start < scalar.length && scalar[start] === 0) start++;
  const significant = scalar.length - start;
  if (significant > order.bytes) {
    throw new Refusal(
      step,
      `${path} holds an EC private key of ${count(BigInt(significant))} bytes, more than the ${count(BigInt(order.bytes))} a ${curve} key has, so it isn't a key on ${curve}; give a key generated on ${curve}, as openssl genpkey makes one`,
    );
  }
  let value = 0n;
  for (const byte of scalar.subarray(start)) value = value * 256n + BigInt(byte);
  if (value === 0n || value >= order.n) {
    throw new Refusal(
      step,
      `${path} holds an EC private key that isn't from 1 to one less than ${curve}'s order, so it isn't a key on ${curve}; give a key generated on ${curve}, as openssl genpkey makes one`,
    );
  }
}

/** The name of a curve an EC key may be on, or a refusal for any other */
function signingCurve(step: string, path: string, curve: string): keyof typeof SIGNING_CURVE_OIDS {
  const name = (Object.keys(SIGNING_CURVE_OIDS) as (keyof typeof SIGNING_CURVE_OIDS)[]).find(
    (key) => SIGNING_CURVE_OIDS[key] === curve,
  );
  if (name !== undefined) return name;
  throw new Refusal(step, `${path} holds an EC key on the curve ${curve}, which can't be used here; ${SIGNING_CURVES}`);
}

/** RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, ..., coefficient, otherPrimeInfos OPTIONAL } */
function checkRsaKey(step: string, path: string, der: Uint8Array, notPem: NotPem): void {
  const items = children(whole(der), 9, 10);
  if (items === undefined || !tagsAre(items, Array<number>(9).fill(0x02))) {
    throw notPem("its RSA key isn't an RSAPrivateKey");
  }
  const version = items[0]?.content;
  const multiPrime = items.length !== 9 || (version?.length === 1 && version[0] === 1);
  if (!multiPrime && (version?.length !== 1 || version[0] !== 0)) {
    throw notPem("its RSA key's version isn't 0, as a key with two primes has");
  }
  if (multiPrime) {
    throw new Refusal(
      step,
      `${path} holds a multi-prime RSA key, which can't be used here; give an RSA key with two primes, as OpenSSL makes by default`,
    );
  }
  const bits = bitLength(items[1]?.content ?? new Uint8Array());
  if (bits > MAX_RSA_BITS) {
    throw new Refusal(
      step,
      `${path} holds a ${count(BigInt(bits))}-bit RSA key, more than the ${count(BigInt(MAX_RSA_BITS))} bits that can be used here; give an RSA key of ${count(BigInt(MAX_RSA_BITS))} bits or fewer`,
    );
  }
}

/**
 * The curve EC parameters name: ECParameters ::= CHOICE { namedCurve OID, implicitCurve NULL, specifiedCurve SEQUENCE }
 * (RFC 5480). Only a named curve is used here; parameters that are missing or NULL name none, which OpenSSL never writes
 */
function namedCurve(step: string, path: string, parameters: Element | undefined, notPem: NotPem): string {
  const curve = oid(parameters);
  if (curve !== undefined) return curve;
  if (parameters?.tag === 0x30) {
    throw new Refusal(
      step,
      `${path} holds an EC key that gives its curve's numbers rather than its name, which can't be used here; ${SIGNING_CURVES}`,
    );
  }
  throw notPem("its EC key doesn't name its curve");
}

/** The bits of an unsigned big-endian number */
function bitLength(content: Uint8Array): number {
  let start = 0;
  while (start < content.length && content[start] === 0) start++;
  const first = content[start];
  return first === undefined ? 0 : (content.length - start - 1) * 8 + (32 - Math.clz32(first));
}

function tagsAre(items: Element[] | undefined, tags: number[]): boolean {
  return items !== undefined && tags.every((tag, i) => items[i]?.tag === tag);
}

function isPrivateKeyBegin(line: string): boolean {
  return line.startsWith('-----BEGIN ') && line.endsWith('PRIVATE KEY-----');
}

/** A line as OpenSSL matches BEGIN and END lines: without the bytes up to space at its end */
function sanitized(line: string): string {
  let end = line.length;
  while (end > 0 && line.charCodeAt(end - 1) <= 0x20) end--;
  return line.slice(0, end);
}

/**
 * A line without the run of spaces, tabs and CRs at its end: a CRLF file has a CR, and pasted keys often have the
 * others. OpenSSL's base64 decoder skips them, and only the decoded bytes go further. A loop, since a regular
 * expression ending in such a run backtracks over every start in it (quadratic time).
 */
const TRAILING: ReadonlySet<number> = new Set([0x20, 0x09, 0x0d]);

function trimmed(line: string): string {
  let end = line.length;
  while (end > 0 && TRAILING.has(line.charCodeAt(end - 1))) end--;
  return line.slice(0, end);
}

/**
 * A traditional key's DEK-Info, if its body starts with the two header lines OpenSSL writes for an encrypted key and
 * a blank line; undefined if it has none. Its key is derived with one MD5 round (EVP_BytesToKey), whatever the
 * cipher, but its plaintext can't be checked: give it to node:crypto only (see the contract above).
 */
function traditionalHeaders(body: string[], notPem: NotPem): string | undefined {
  if (!body[0]?.includes(':')) return undefined;
  // spaced as OpenSSL takes them; the block written from them is spaced as OpenSSL writes it
  const procType = /^Proc-Type:[ \t]*4,[ \t]*ENCRYPTED[ \t]*$/.test(body[0]);
  const dekInfo = /^DEK-Info:[ \t]*([A-Z0-9-]+,(?:[0-9A-F]{2})+)[ \t]*$/i.exec(body[1] ?? '')?.[1];
  if (!procType || dekInfo === undefined || body[2] !== '') {
    throw notPem(HEADERS);
  }
  return dekInfo;
}

/** The bytes of a PEM body: base64 lines of at most MAX_LINE characters, padded at the end only, as OpenSSL writes */
function decoded(lines: string[], isDer: boolean, notPem: NotPem): Buffer {
  if (lines.some((line) => !/^[A-Za-z0-9+/=]+$/.test(line))) {
    throw notPem("its body has a blank line or a character that isn't base64");
  }
  if (lines.some((line) => line.length > MAX_LINE)) {
    throw notPem(`its body has a line longer than ${MAX_LINE} characters`);
  }
  const base64 = lines.join('');
  const der = Buffer.from(base64, 'base64');
  // a decoder skips what it can't read and stops at padding: only base64 that writes back the same is read
  if (der.toString('base64') !== base64) {
    throw notPem('its base64 has padding before its end, or is cut short');
  }
  if (isDer && whole(der) === undefined) {
    throw notPem("its bytes aren't one whole DER value");
  }
  return der;
}

/** The key as PEM, in 64-character lines, with its DEK-Info if it is traditionally encrypted */
function armoured(label: string, der: Buffer, dekInfo: string | undefined): string {
  const base64 = der.toString('base64').replace(/.{64}/g, '$&\n').replace(/\n$/, '');
  const headers = dekInfo === undefined ? '' : `Proc-Type: 4,ENCRYPTED\nDEK-Info: ${dekInfo}\n\n`;
  return `-----BEGIN ${label}-----\n${headers}${base64}\n-----END ${label}-----\n`;
}

interface Prf {
  name: string;
  /** How many HMAC-SHA256 iterations one of its iterations takes as long as, rounded up (ADR 0004) */
  weight: bigint;
}

const SHA1: Prf = { name: 'HMAC-SHA1', weight: 1n };

/**
 * The PBKDF2 hashes a key may use: SHA-1 (the default when none is named) and SHA-2. The others (MD5, SHA-512/224,
 * SHA-512/256, SHA-3) OpenSSL doesn't write, and SHA-3 is five times slower; they are refused as unknown. SHA-1 and
 * SHA-224 take two outputs for a 32-byte key, so twice the iterations' work, which the iteration cap keeps under the
 * work cap.
 */
const PRFS: Readonly<Record<string, Prf>> = {
  '1.2.840.113549.2.7': SHA1,
  '1.2.840.113549.2.8': { name: 'HMAC-SHA224', weight: 1n },
  '1.2.840.113549.2.9': { name: 'HMAC-SHA256', weight: 1n },
  '1.2.840.113549.2.10': { name: 'HMAC-SHA384', weight: 4n },
  '1.2.840.113549.2.11': { name: 'HMAC-SHA512', weight: 4n },
};

/**
 * The PBES2 ciphers a key may use, with their key sizes in bytes: the CBC ciphers `openssl pkcs8 -v2` writes and
 * node:crypto opens by default (AES, triple DES, Camellia, ARIA and SM4). Every other cipher is refused, so the key
 * length a derivation makes is always one of these.
 */
const CIPHER_KEY_BYTES: Readonly<Record<string, bigint>> = {
  '2.16.840.1.101.3.4.1.2': 16n,
  '2.16.840.1.101.3.4.1.22': 24n,
  '2.16.840.1.101.3.4.1.42': 32n,
  '1.2.840.113549.3.7': 24n,
  '1.2.392.200011.61.1.1.1.2': 16n,
  '1.2.392.200011.61.1.1.1.3': 24n,
  '1.2.392.200011.61.1.1.1.4': 32n,
  '1.2.410.200046.1.1.2': 16n,
  '1.2.410.200046.1.1.7': 24n,
  '1.2.410.200046.1.1.12': 32n,
  '1.2.156.10197.1.104.2': 16n,
};

const PBES2 = '1.2.840.113549.1.5.13';
const PBKDF2 = '1.2.840.113549.1.5.12';
const SCRYPT = '1.3.6.1.4.1.11591.4.11';
/**
 * The PKCS#12 schemes with ciphers OpenSSL reads without its legacy provider: 3-key and 2-key triple DES. Each
 * iteration hashes with SHA-1 for the key and again for the IV, so it counts as three (ADR 0004). The other PKCS#12
 * and PBES1 schemes use RC2, RC4, DES or MD2, which OpenSSL 3 doesn't read, so they are refused as unknown.
 */
const PKCS12_SCHEMES = new Set(['1.2.840.113549.1.12.1.3', '1.2.840.113549.1.12.1.4']);
const PKCS12_WEIGHT = 3n;

/** An INTEGER longer than this can't be a cost anyone means; it is refused as unreadable */
const MAX_INTEGER_BYTES = 8;

interface Element {
  tag: number;
  content: Uint8Array;
}

/** What deriving the key costs, read from the key's own parameters */
type Cost =
  | { kdf: 'iterations'; iterations: bigint; name: string; work: bigint }
  | { kdf: 'scrypt'; n: bigint; r: bigint; p: bigint }
  | { kdf: 'keyLength'; given: bigint; cipher: bigint }
  | { kdf: 'unknown'; oid: string }
  | { kdf: 'unreadable' };

/** Refuses an EncryptedPrivateKeyInfo whose parameters can't be read, aren't ones read here, or ask for too much work */
function checkCost(step: string, path: string, der: Uint8Array): void {
  const cost = costOf(der);
  switch (cost.kdf) {
    case 'unreadable':
      throw new Refusal(step, `${path}'s encryption parameters can't be read; give the whole key, or ${REENCRYPT}`);
    case 'unknown':
      throw new Refusal(step, `${path} is encrypted with a scheme that can't be read (${cost.oid}); ${REENCRYPT}`);
    case 'keyLength':
      throw new Refusal(
        step,
        `${path}'s encryption asks for a ${count(cost.given)}-byte key, and its cipher takes ${count(cost.cipher)} bytes; ${REENCRYPT}`,
      );
    case 'iterations':
      if (cost.iterations > MAX_KEY_ITERATIONS) {
        throw new Refusal(
          step,
          `${path}'s encryption asks for ${count(cost.iterations)} iterations, more than the ${count(MAX_KEY_ITERATIONS)} that can be read in reasonable time; ${REENCRYPT}`,
        );
      }
      if (cost.work > MAX_KEY_WORK) {
        throw new Refusal(
          step,
          `${path}'s encryption asks for ${count(cost.iterations)} iterations of ${cost.name}, as much work as ${count(cost.work)} of HMAC-SHA256 and more than the ${count(MAX_KEY_WORK)} that can be read in reasonable time; ${REENCRYPT}`,
        );
      }
      return;
    case 'scrypt': {
      const { n, r, p } = cost;
      // OpenSSL refuses these before it derives anything; they are refused here so every reader refuses them alike
      if (n < 2n || (n & (n - 1n)) !== 0n || r === 0n || p === 0n) {
        throw new Refusal(
          step,
          `${path}'s scrypt encryption has N = ${count(n)}, r = ${count(r)} and p = ${count(p)}, and N must be a power of two above 1 and r and p at least 1; ${REENCRYPT}`,
        );
      }
      if (n * r * p > MAX_SCRYPT_WORK) {
        throw new Refusal(
          step,
          `${path}'s scrypt encryption asks for N × r × p = ${count(n * r * p)}, more than the ${count(MAX_SCRYPT_WORK)} that can be read in reasonable time; ${REENCRYPT}`,
        );
      }
      return;
    }
  }
}

function count(value: bigint): string {
  return value.toLocaleString('en-US');
}

function costOf(der: Uint8Array): Cost {
  // EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING };
  // every SEQUENCE is read with exactly the elements it can have
  const [algorithm, data] = children(whole(der), 2, 2) ?? [];
  const [schemeOid, parameters] = children(algorithm, 2, 2) ?? [];
  const scheme = oid(schemeOid);
  if (scheme === undefined || data?.tag !== 0x04) return { kdf: 'unreadable' };
  if (PKCS12_SCHEMES.has(scheme)) {
    // pkcs-12PbeParams ::= SEQUENCE { salt OCTET STRING, iterations INTEGER }
    const [salt, count] = children(parameters, 2, 2) ?? [];
    const iterations = unsigned(count);
    if (salt?.tag !== 0x04 || iterations === undefined) return { kdf: 'unreadable' };
    return { kdf: 'iterations', iterations, name: 'the PKCS#12 SHA-1 derivation', work: iterations * PKCS12_WEIGHT };
  }
  if (scheme !== PBES2) return { kdf: 'unknown', oid: scheme };
  // PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, encryptionScheme AlgorithmIdentifier }
  const [kdf, cipher] = children(parameters, 2, 2) ?? [];
  // a KDF's parameters are read only for PBKDF2 and scrypt: any other is named, whatever it holds
  const [kdfOid, kdfParameters] = children(kdf, 1, 2) ?? [];
  // the cipher's AlgorithmIdentifier: its OID and its IV
  const [cipherOid, iv] = children(cipher, 2, 2) ?? [];
  const kdfName = oid(kdfOid);
  const cipherName = oid(cipherOid);
  if (kdfName === undefined || cipherName === undefined || iv?.tag !== 0x04) return { kdf: 'unreadable' };
  const keyBytes = CIPHER_KEY_BYTES[cipherName];
  if (keyBytes === undefined) return { kdf: 'unknown', oid: cipherName };
  if (kdfName === PBKDF2) return pbkdf2Cost(kdfParameters, keyBytes);
  if (kdfName === SCRYPT) {
    // scrypt-params ::= SEQUENCE { salt, costParameter N, blockSize r, parallelizationParameter p, keyLength OPTIONAL }
    const values = children(kdfParameters, 4, 5);
    const [n, r, p] = [unsigned(values?.[1]), unsigned(values?.[2]), unsigned(values?.[3])];
    if (values?.[0]?.tag !== 0x04 || n === undefined || r === undefined || p === undefined)
      return { kdf: 'unreadable' };
    const keyLength = keyLengthOf(values[4], keyBytes);
    if (keyLength !== undefined) return keyLength;
    return { kdf: 'scrypt', n, r, p };
  }
  return { kdf: 'unknown', oid: kdfName };
}

/**
 * The refusal for a keyLength that isn't the cipher's key size, as OpenSSL 3.5 refuses it
 * (EVP_R_UNSUPPORTED_KEYLENGTH) before it derives anything; undefined if there is none or it is the cipher's
 */
function keyLengthOf(element: Element | undefined, keyBytes: bigint): Cost | undefined {
  if (element === undefined) return undefined;
  const given = unsigned(element);
  if (given === undefined) return { kdf: 'unreadable' };
  return given === keyBytes ? undefined : { kdf: 'keyLength', given, cipher: keyBytes };
}

/**
 * PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER, keyLength INTEGER OPTIONAL,
 * prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
 */
function pbkdf2Cost(parameters: Element | undefined, keyBytes: bigint): Cost {
  const values = children(parameters, 2, 4);
  const iterations = unsigned(values?.[1]);
  if (values?.[0]?.tag !== 0x04 || iterations === undefined) return { kdf: 'unreadable' };
  const rest = values.slice(2);
  const keyLength = keyLengthOf(rest[0]?.tag === 0x02 ? rest.shift() : undefined, keyBytes);
  if (keyLength !== undefined) return keyLength;
  if (rest.length > 1) return { kdf: 'unreadable' };
  let prf = SHA1;
  if (rest[0] !== undefined) {
    // AlgorithmIdentifier: the hash's OID and NULL, or the OID alone
    const [prfOid, prfParameters] = children(rest[0], 1, 2) ?? [];
    const name = oid(prfOid);
    if (
      name === undefined ||
      (prfParameters !== undefined && (prfParameters.tag !== 0x05 || prfParameters.content.length !== 0))
    ) {
      return { kdf: 'unreadable' };
    }
    const known = PRFS[name];
    if (known === undefined) return { kdf: 'unknown', oid: name };
    prf = known;
  }
  return { kdf: 'iterations', iterations, name: prf.name, work: iterations * prf.weight };
}

/** A non-negative INTEGER of at most MAX_INTEGER_BYTES, or undefined */
function unsigned(element: Element | undefined): bigint | undefined {
  if (element?.tag !== 0x02) return undefined;
  const { content } = element;
  if (content.length === 0 || content.length > MAX_INTEGER_BYTES + 1 || (content[0] ?? 0) & 0x80) return undefined;
  const value = BigInt(`0x${Buffer.from(content).toString('hex')}`);
  return value < 2n ** BigInt(MAX_INTEGER_BYTES * 8) ? value : undefined;
}

/** The dotted form of an OBJECT IDENTIFIER, or undefined */
function oid(element: Element | undefined): string | undefined {
  if (element?.tag !== 0x06 || element.content.length === 0 || element.content.length > 64) return undefined;
  const arcs: bigint[] = [];
  let value = 0n;
  for (const byte of element.content) {
    value = value * 128n + BigInt(byte & 0x7f);
    if (!(byte & 0x80)) {
      arcs.push(value);
      value = 0n;
    }
  }
  // the last byte must end an arc
  if ((element.content.at(-1) ?? 0) & 0x80) return undefined;
  const first = arcs.shift() ?? 0n;
  const head = first < 80n ? [first / 40n, first % 40n] : [2n, first - 80n];
  return [...head, ...arcs].join('.');
}

/** The one element the bytes hold, or undefined if they hold anything else */
function whole(der: Uint8Array): Element | undefined {
  const read = element(der, 0);
  return read?.end === der.length ? read.element : undefined;
}

/**
 * The elements of a SEQUENCE that holds from `min` to `max` of them, or undefined if it holds another number or doesn't
 * read to its end. It stops at the first element past `max`, so it keeps at most `max` elements and walks at most
 * `max` + 1, however many the SEQUENCE holds.
 */
function children(given: Element | undefined, min: number, max: number): Element[] | undefined {
  if (given?.tag !== 0x30) return undefined;
  const items: Element[] = [];
  for (let offset = 0; offset < given.content.length;) {
    if (items.length === max) return undefined;
    const read = element(given.content, offset);
    if (read === undefined) return undefined;
    items.push(read.element);
    offset = read.end;
  }
  return items.length < min ? undefined : items;
}

/**
 * The element at `offset`, read as DER: a single-byte tag, as these structures have, and a definite length in its
 * shortest form, so no other reader can take the bytes differently
 */
function element(der: Uint8Array, offset: number): { element: Element; end: number } | undefined {
  const tag = der[offset];
  const first = der[offset + 1];
  if (tag === undefined || first === undefined || (tag & 0x1f) === 0x1f) return undefined;
  let length = first;
  let start = offset + 2;
  if (first & 0x80) {
    const bytes = first & 0x7f;
    // indefinite, longer than any key text, or with a leading zero octet
    if (bytes === 0 || bytes > 4 || der[start] === 0) return undefined;
    length = 0;
    for (let i = 0; i < bytes; i++) {
      const byte = der[start + i];
      if (byte === undefined) return undefined;
      length = length * 256 + byte;
    }
    if (length < 0x80) return undefined;
    start += bytes;
  }
  const end = start + length;
  if (end > der.length) return undefined;
  return { element: { tag, content: der.subarray(start, end) }, end };
}
