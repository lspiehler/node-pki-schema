import { isHex, isOid, shown } from './checks.ts';
import { HASHES, type Hash } from './key.ts';
import { PUBLIC_KEY_OIDS, SIGNING_CURVE_OIDS, SLH_DSA_OIDS } from './key-encryption.ts';

/**
 * How a certificate or request was signed, as a parse result gives it. The four typed schemes are exactly the
 * encodings node-openssl-cert3 and node-pki-signer2 write, so a typed result can be signed again the same way:
 * - pkcs1: PKCS #1 v1.5 with this hash, parameters NULL
 * - ecdsa: ECDSA with this hash, no parameters
 * - pss: RSA-PSS with this hash for the message and MGF1, a salt as long as the hash and trailer field 1, in the
 *   encoding the CA/Browser Forum gives (Baseline Requirements 7.1.3.2.1)
 * - pure: a key that signs without a separate hash, no parameters
 * - other: anything else (SHA-1, MD5, other parameters, other algorithms), with the parameters as sent in hex
 */
export type ParsedSignatureAlgorithm =
  | { scheme: 'pkcs1'; hash: Hash }
  | { scheme: 'ecdsa'; hash: Hash }
  | { scheme: 'pss'; hash: Hash }
  | { scheme: 'pure'; algorithm: PureAlgorithm }
  /** parameters: the AlgorithmIdentifier's parameters, one DER element in hex, when there are any */
  | { scheme: 'other'; oid: string; parameters?: string };

/** The twelve SLH-DSA parameter sets (FIPS 205), by NIST's names */
export type SlhDsaAlgorithm = keyof typeof SLH_DSA_OIDS;

/** The keys that sign without a separate hash: Ed25519, Ed448 and ML-DSA by the names generate and the parse shapes give them, SLH-DSA by NIST's names */
export type PureAlgorithm = 'ED25519' | 'ED448' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' | SlhDsaAlgorithm;

/**
 * Signature algorithm identifiers by OpenSSL's names, the typed ones and the others certificates often carry, so
 * both readers and anyone showing an 'other' algorithm name them alike
 */
export const SIGNATURE_ALGORITHM_OIDS = {
  sha256WithRSAEncryption: '1.2.840.113549.1.1.11',
  sha384WithRSAEncryption: '1.2.840.113549.1.1.12',
  sha512WithRSAEncryption: '1.2.840.113549.1.1.13',
  'ecdsa-with-SHA256': '1.2.840.10045.4.3.2',
  'ecdsa-with-SHA384': '1.2.840.10045.4.3.3',
  'ecdsa-with-SHA512': '1.2.840.10045.4.3.4',
  rsassaPss: '1.2.840.113549.1.1.10',
  ED25519: '1.3.101.112',
  ED448: '1.3.101.113',
  'ML-DSA-44': '2.16.840.1.101.3.4.3.17',
  'ML-DSA-65': '2.16.840.1.101.3.4.3.18',
  'ML-DSA-87': '2.16.840.1.101.3.4.3.19',
  ...SLH_DSA_OIDS,
  md5WithRSAEncryption: '1.2.840.113549.1.1.4',
  sha1WithRSAEncryption: '1.2.840.113549.1.1.5',
  sha224WithRSAEncryption: '1.2.840.113549.1.1.14',
  'ecdsa-with-SHA1': '1.2.840.10045.4.1',
  'ecdsa-with-SHA224': '1.2.840.10045.4.3.1',
} as const;

const PKCS1: Record<Hash, string> = {
  sha256: SIGNATURE_ALGORITHM_OIDS.sha256WithRSAEncryption,
  sha384: SIGNATURE_ALGORITHM_OIDS.sha384WithRSAEncryption,
  sha512: SIGNATURE_ALGORITHM_OIDS.sha512WithRSAEncryption,
};

const ECDSA: Record<Hash, string> = {
  sha256: SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA256'],
  sha384: SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA384'],
  sha512: SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA512'],
};

/** NULL, the parameters PKCS #1 v1.5 signatures carry */
const NULL = '0500';

/**
 * RSASSA-PSS-params for each hash, byte for byte as the Baseline Requirements (7.1.3.2.1) give them and OpenSSL 3.5
 * writes them: the hash and MGF1 with NULL parameters, the salt as long as the hash, no trailer field
 */
export const PSS_PARAMETERS: Readonly<Record<Hash, string>> = {
  sha256:
    '3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120',
  sha384:
    '3034a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130',
  sha512:
    '3034a00f300d06096086480165030402030500a11c301a06092a864886f70d010108300d06096086480165030402030500a203020140',
};

const PURE: readonly PureAlgorithm[] = [
  'ED25519',
  'ED448',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
  ...(Object.keys(SLH_DSA_OIDS) as SlhDsaAlgorithm[]),
];

/**
 * Names an AlgorithmIdentifier as a parse result gives it. `parameters` is the parameters element in hex as it was
 * sent, or undefined when there are none. Only the exact encodings the signers write are typed; anything else,
 * absent NULL parameters on PKCS #1 included, is 'other', so it is never taken for something it isn't. Throws a
 * RangeError for an oid that isn't a dotted object identifier in canonical form, or parameters that aren't hex.
 */
export function signatureAlgorithmFrom(oid: string, parameters: string | undefined): ParsedSignatureAlgorithm {
  checkIdentifier('oid', oid);
  if (parameters !== undefined && !isHex(parameters)) {
    throw new RangeError('parameters must be the parameters element in hex, or undefined when there are none');
  }
  const given = parameters?.toLowerCase();
  const hashOf = (table: Record<Hash, string>) => (Object.keys(table) as Hash[]).find((hash) => table[hash] === oid);
  const pkcs1 = hashOf(PKCS1);
  if (pkcs1 !== undefined && given === NULL) return { scheme: 'pkcs1', hash: pkcs1 };
  const ecdsa = hashOf(ECDSA);
  if (ecdsa !== undefined && given === undefined) return { scheme: 'ecdsa', hash: ecdsa };
  if (oid === SIGNATURE_ALGORITHM_OIDS.rsassaPss) {
    // PSS is recognised by its parameters, which name the hash
    const pss = (Object.keys(PSS_PARAMETERS) as Hash[]).find((hash) => PSS_PARAMETERS[hash] === given);
    if (pss !== undefined) return { scheme: 'pss', hash: pss };
  }
  const pure = PURE.find((algorithm) => SIGNATURE_ALGORITHM_OIDS[algorithm] === oid);
  if (pure !== undefined && given === undefined) return { scheme: 'pure', algorithm: pure };
  return given === undefined ? { scheme: 'other', oid } : { scheme: 'other', oid, parameters: given };
}

/** Throws a RangeError unless `value` is a dotted object identifier in canonical form (no leading zeros) */
function checkIdentifier(what: string, value: unknown): void {
  if (typeof value !== 'string' || !isOid(value)) {
    throw new RangeError(`${what} must be an object identifier in dotted form, such as 1.2.840.113549.1.1.11`);
  }
}

/**
 * The AlgorithmIdentifier a signature algorithm is written with: the inverse of signatureAlgorithmFrom. Throws a
 * RangeError for a scheme, hash or algorithm it doesn't know.
 */
export function signatureAlgorithmIdentifier(algorithm: ParsedSignatureAlgorithm): {
  oid: string;
  parameters?: string;
} {
  const hashOf = (hash: Hash): Hash => {
    if (!HASHES.includes(hash)) throw new RangeError(`${shown(hash)} isn't a hash: use ${HASHES.join(', ')}`);
    return hash;
  };
  switch (algorithm.scheme) {
    case 'pkcs1':
      return { oid: PKCS1[hashOf(algorithm.hash)], parameters: NULL };
    case 'ecdsa':
      return { oid: ECDSA[hashOf(algorithm.hash)] };
    case 'pss':
      return { oid: SIGNATURE_ALGORITHM_OIDS.rsassaPss, parameters: PSS_PARAMETERS[hashOf(algorithm.hash)] };
    case 'pure':
      if (!PURE.includes(algorithm.algorithm)) {
        throw new RangeError(`${shown(algorithm.algorithm)} isn't a key that signs without a separate hash`);
      }
      return { oid: SIGNATURE_ALGORITHM_OIDS[algorithm.algorithm] };
    case 'other':
      checkIdentifier('oid', algorithm.oid);
      return algorithm.parameters === undefined
        ? { oid: algorithm.oid }
        : { oid: algorithm.oid, parameters: algorithm.parameters };
    default:
      throw new RangeError(`${shown(algorithm)} isn't a signature algorithm`);
  }
}

export { PUBLIC_KEY_OIDS };

/**
 * Named curves: the three generate makes by their NIST names, and others certificates carry by OpenSSL's names. A
 * curve outside this table is given as its object identifier.
 */
export const CURVE_OIDS = {
  ...SIGNING_CURVE_OIDS,
  secp256k1: '1.3.132.0.10',
  brainpoolP256r1: '1.3.36.3.3.2.8.1.1.7',
  brainpoolP384r1: '1.3.36.3.3.2.8.1.1.11',
  brainpoolP512r1: '1.3.36.3.3.2.8.1.1.13',
} as const;

/**
 * A public key's type, as a parse result gives it: the KeyAlgorithm names generate uses, plus RSA-PSS (a key
 * restricted to PSS), Ed448, SLH-DSA by NIST's names and curves outside generate's list. An EC key with explicit curve parameters, and any other
 * algorithm, is 'other' with the algorithm's object identifier.
 */
export type PublicKeyAlgorithm =
  | { algorithm: 'RSA' | 'RSA-PSS'; bits: number }
  /** a name from CURVE_OIDS, or the curve's object identifier */
  | { algorithm: 'EC'; curve: string }
  | { algorithm: 'ED25519' | 'ED448' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' | SlhDsaAlgorithm }
  | { algorithm: 'other'; oid: string };

/** A public key in a parse result: its type, and the SubjectPublicKeyInfo in hex (DER) */
export type ParsedPublicKey = PublicKeyAlgorithm & { der: string };

/**
 * Names a public key from its SubjectPublicKeyInfo: the algorithm's object identifier and, from the AlgorithmIdentifier
 * and the key, the named curve's object identifier for an EC key (undefined for explicit parameters), an RSA
 * modulus's length in bits (modulusBits) and the parameters in hex when there are any. A key that signs without a
 * separate hash takes no parameters (RFC 8410, FIPS 204, FIPS 205), so one with parameters is 'other', as it is for OpenSSL,
 * which can't load it. Throws a RangeError for an identifier that isn't canonical or bits that aren't a whole number
 * above zero.
 */
export function publicKeyAlgorithmFrom(
  oid: string,
  details: { curve?: string; bits?: number; parameters?: string },
): PublicKeyAlgorithm {
  checkIdentifier('oid', oid);
  if (details.curve !== undefined) checkIdentifier('curve', details.curve);
  if (details.bits !== undefined && (!Number.isSafeInteger(details.bits) || details.bits <= 0)) {
    throw new RangeError("bits must be a whole number above zero, the modulus's significant bits");
  }
  const name = (Object.keys(PUBLIC_KEY_OIDS) as (keyof typeof PUBLIC_KEY_OIDS)[]).find(
    (key) => PUBLIC_KEY_OIDS[key] === oid,
  );
  switch (name) {
    case undefined:
      return { algorithm: 'other', oid };
    case 'RSA':
    case 'RSA-PSS':
      return details.bits === undefined ? { algorithm: 'other', oid } : { algorithm: name, bits: details.bits };
    case 'EC': {
      const { curve } = details;
      if (curve === undefined) return { algorithm: 'other', oid };
      const named = (Object.keys(CURVE_OIDS) as (keyof typeof CURVE_OIDS)[]).find((key) => CURVE_OIDS[key] === curve);
      return { algorithm: 'EC', curve: named ?? curve };
    }
    default:
      return details.parameters === undefined ? { algorithm: name } : { algorithm: 'other', oid };
  }
}

/**
 * An RSA modulus's length in bits from its INTEGER content in hex: the significant bits, as OpenSSL counts them
 * (BN_num_bits), not the octets times eight. Throws a RangeError for content that isn't hex or a modulus of zero.
 */
export function modulusBits(content: string): number {
  if (!isHex(content)) throw new RangeError('the modulus must be hex in whole bytes');
  const digits = content.replace(/^0+/, '');
  if (digits === '') throw new RangeError('the modulus is zero');
  return (digits.length - 1) * 4 + parseInt(digits[0] ?? '0', 16).toString(2).length;
}
