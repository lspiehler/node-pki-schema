import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { describe, test } from 'node:test';
import {
  CURVE_OIDS,
  PSS_PARAMETERS,
  PUBLIC_KEY_OIDS,
  SIGNATURE_ALGORITHM_OIDS,
  modulusBits,
  publicKeyAlgorithmFrom,
  signatureAlgorithmFrom,
  signatureAlgorithmIdentifier,
  type ParsedSignatureAlgorithm,
} from './algorithms.ts';
import { HASHES } from './key.ts';
import { SLH_DSA_OIDS } from './key-encryption.ts';

/** An OBJECT IDENTIFIER element in hex, for identifiers whose arcs are each under 16,384 */
function objectIdentifierHex(dotted: string): string {
  const [first = 0, second = 0, ...rest] = dotted.split('.').map(Number);
  const octets = [first * 40 + second, ...rest].flatMap((arc) => (arc < 128 ? [arc] : [0x80 | (arc >> 7), arc & 0x7f]));
  return Buffer.from([0x06, octets.length, ...octets]).toString('hex');
}

describe('signatureAlgorithmFrom', () => {
  test('types PKCS #1 v1.5 only with NULL parameters', () => {
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.11', '0500'), { scheme: 'pkcs1', hash: 'sha256' });
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.12', '0500'), { scheme: 'pkcs1', hash: 'sha384' });
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.13', '0500'), { scheme: 'pkcs1', hash: 'sha512' });
    // left out, the signers would write NULL: so it isn't what they write
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.11', undefined), {
      scheme: 'other',
      oid: '1.2.840.113549.1.1.11',
    });
  });

  test('types ECDSA and the pure schemes only without parameters', () => {
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.10045.4.3.3', undefined), { scheme: 'ecdsa', hash: 'sha384' });
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.10045.4.3.2', '0500'), {
      scheme: 'other',
      oid: '1.2.840.10045.4.3.2',
      parameters: '0500',
    });
    assert.deepEqual(signatureAlgorithmFrom('1.3.101.112', undefined), { scheme: 'pure', algorithm: 'ED25519' });
    assert.deepEqual(signatureAlgorithmFrom('2.16.840.1.101.3.4.3.18', undefined), {
      scheme: 'pure',
      algorithm: 'ML-DSA-65',
    });
    assert.deepEqual(signatureAlgorithmFrom('1.3.101.112', '0500'), {
      scheme: 'other',
      oid: '1.3.101.112',
      parameters: '0500',
    });
  });

  test('types every SLH-DSA parameter set as a pure scheme, only without parameters, and writes it back', () => {
    // the twelve FIPS 205 identifiers, 2.16.840.1.101.3.4.3.20 to .31, as OpenSSL 3.5 names them
    const sets = ['SHA2', 'SHAKE'].flatMap((hash) =>
      ['128', '192', '256'].flatMap((bits) => ['s', 'f'].map((speed) => `SLH-DSA-${hash}-${bits}${speed}`)),
    );
    assert.equal(sets.length, 12);
    for (const [index, name] of sets.entries()) {
      const oid = `2.16.840.1.101.3.4.3.${20 + index}`;
      assert.deepEqual(signatureAlgorithmFrom(oid, undefined), { scheme: 'pure', algorithm: name }, name);
      assert.deepEqual(signatureAlgorithmIdentifier({ scheme: 'pure', algorithm: name as never }), { oid }, name);
      assert.deepEqual(signatureAlgorithmFrom(oid, '0500'), { scheme: 'other', oid, parameters: '0500' }, name);
      assert.deepEqual(publicKeyAlgorithmFrom(oid, {}), { algorithm: name }, name);
      assert.deepEqual(publicKeyAlgorithmFrom(oid, { parameters: '0500' }), { algorithm: 'other', oid }, name);
    }
    // the next identifier in the arc isn't one of them
    assert.deepEqual(signatureAlgorithmFrom('2.16.840.1.101.3.4.3.32', undefined), {
      scheme: 'other',
      oid: '2.16.840.1.101.3.4.3.32',
    });
  });

  test("SLH-DSA keys node:crypto makes carry the identifier and no parameters, as they're named", () => {
    for (const name of Object.keys(SLH_DSA_OIDS) as (keyof typeof SLH_DSA_OIDS)[]) {
      const spki = generateKeyPairSync(name.toLowerCase() as never).publicKey.export({ type: 'spki', format: 'der' });
      // SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OBJECT IDENTIFIER } , BIT STRING }, the identifier alone
      const identifier = spki.subarray(4, 4 + 2 + spki[5]!);
      assert.equal(spki[2], 0x30);
      assert.equal(spki[3], identifier.length);
      assert.equal(identifier.toString('hex'), objectIdentifierHex(PUBLIC_KEY_OIDS[name]));
    }
  });

  test('names the signature algorithm of certificates OpenSSL 3.5.5 signed with SLH-DSA and Ed448 keys', () => {
    // each certificate's signatureAlgorithm, from `openssl req -x509 -newkey <algorithm> -subj /CN=x -outform DER`:
    // the identifier alone, as RFC 8410 and FIPS 205 give it
    const signed: Record<string, string> = {
      'SLH-DSA-SHA2-128s': '300b0609608648016503040314',
      'SLH-DSA-SHA2-128f': '300b0609608648016503040315',
      'SLH-DSA-SHA2-192s': '300b0609608648016503040316',
      'SLH-DSA-SHA2-192f': '300b0609608648016503040317',
      'SLH-DSA-SHA2-256s': '300b0609608648016503040318',
      'SLH-DSA-SHA2-256f': '300b0609608648016503040319',
      'SLH-DSA-SHAKE-128s': '300b060960864801650304031a',
      'SLH-DSA-SHAKE-128f': '300b060960864801650304031b',
      'SLH-DSA-SHAKE-192s': '300b060960864801650304031c',
      'SLH-DSA-SHAKE-192f': '300b060960864801650304031d',
      'SLH-DSA-SHAKE-256s': '300b060960864801650304031e',
      'SLH-DSA-SHAKE-256f': '300b060960864801650304031f',
      ED448: '300506032b6571',
    };
    for (const [name, algorithm] of Object.entries(signed)) {
      const oid = (SIGNATURE_ALGORITHM_OIDS as Record<string, string>)[name]!;
      assert.equal(algorithm.slice(4), objectIdentifierHex(oid), name);
      assert.deepEqual(signatureAlgorithmFrom(oid, undefined), { scheme: 'pure', algorithm: name }, name);
      assert.deepEqual(signatureAlgorithmIdentifier({ scheme: 'pure', algorithm: name as never }), { oid }, name);
    }
  });

  test('types PSS only with the parameters the Baseline Requirements give', () => {
    for (const hash of HASHES) {
      assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.10', PSS_PARAMETERS[hash]), { scheme: 'pss', hash });
    }
    // the same with the hash parameters left out, as some signers write it
    const absent =
      '3030a00d300b0609608648016503040201a11a301806092a864886f70d010108300b0609608648016503040201a203020120';
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.10', absent), {
      scheme: 'other',
      oid: '1.2.840.113549.1.1.10',
      parameters: absent,
    });
  });

  test('gives anything else as other, with the parameters in lowercase hex', () => {
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.5', '0500'), {
      scheme: 'other',
      oid: '1.2.840.113549.1.1.5',
      parameters: '0500',
    });
    // dsa-with-sha256, which nothing here names, and Ed448 with parameters, which RFC 8410 gives none
    assert.deepEqual(signatureAlgorithmFrom('2.16.840.1.101.3.4.3.2', undefined), {
      scheme: 'other',
      oid: '2.16.840.1.101.3.4.3.2',
    });
    assert.deepEqual(signatureAlgorithmFrom('1.3.101.113', '0500'), {
      scheme: 'other',
      oid: '1.3.101.113',
      parameters: '0500',
    });
    assert.deepEqual(signatureAlgorithmFrom('1.2.840.113549.1.1.10', PSS_PARAMETERS.sha256.toUpperCase()), {
      scheme: 'pss',
      hash: 'sha256',
    });
    assert.deepEqual(signatureAlgorithmFrom('1.2.3.4', '04020A0B'), {
      scheme: 'other',
      oid: '1.2.3.4',
      parameters: '04020a0b',
    });
  });

  test('signatureAlgorithmIdentifier is its inverse', () => {
    const algorithms: ParsedSignatureAlgorithm[] = [
      ...HASHES.flatMap((hash): ParsedSignatureAlgorithm[] => [
        { scheme: 'pkcs1', hash },
        { scheme: 'ecdsa', hash },
        { scheme: 'pss', hash },
      ]),
      { scheme: 'pure', algorithm: 'ED25519' },
      { scheme: 'pure', algorithm: 'ED448' },
      { scheme: 'pure', algorithm: 'ML-DSA-44' },
      { scheme: 'pure', algorithm: 'ML-DSA-65' },
      { scheme: 'pure', algorithm: 'ML-DSA-87' },
      { scheme: 'other', oid: '1.2.840.113549.1.1.5', parameters: '0500' },
      { scheme: 'other', oid: '2.16.840.1.101.3.4.3.2' },
    ];
    for (const algorithm of algorithms) {
      const { oid, parameters } = signatureAlgorithmIdentifier(algorithm);
      assert.deepEqual(signatureAlgorithmFrom(oid, parameters), algorithm);
    }
    assert.deepEqual(signatureAlgorithmIdentifier({ scheme: 'pkcs1', hash: 'sha256' }), {
      oid: '1.2.840.113549.1.1.11',
      parameters: '0500',
    });
  });
});

describe('the naming helpers refuse what they are not given to name', () => {
  test('signatureAlgorithmFrom', () => {
    for (const oid of ['', 'sha256', '1.3.132.00.34', '1']) {
      assert.throws(() => signatureAlgorithmFrom(oid, undefined), /oid must be an object identifier in dotted form/);
    }
    for (const parameters of ['', '0', 'zz']) {
      assert.throws(() => signatureAlgorithmFrom('1.2.840.113549.1.1.11', parameters), /parameters must be/);
    }
  });

  test('signatureAlgorithmIdentifier', () => {
    const bad = [
      { scheme: 'pkcs1', hash: 'sha1' },
      { scheme: 'pss', hash: 'md5' },
      { scheme: 'pure', algorithm: 'RSA' },
      { scheme: 'other', oid: 'x' },
      { scheme: 'nope' },
    ];
    for (const algorithm of bad) {
      assert.throws(() => signatureAlgorithmIdentifier(algorithm as unknown as ParsedSignatureAlgorithm), RangeError);
    }
  });

  test('publicKeyAlgorithmFrom', () => {
    assert.throws(
      () => publicKeyAlgorithmFrom('1.2.840.113549.1.1.1', { bits: 0 }),
      /bits must be a whole number above zero/,
    );
    assert.throws(() => publicKeyAlgorithmFrom('1.2.840.113549.1.1.1', { bits: 1.5 }), /bits/);
    assert.throws(() => publicKeyAlgorithmFrom('1.2.840.10045.2.1', { curve: '1.3.132.00.34' }), /curve must be/);
    assert.throws(() => publicKeyAlgorithmFrom('rsa', {}), /oid must be/);
  });

  test('modulusBits counts the significant bits, as OpenSSL does', () => {
    assert.equal(modulusBits('00' + 'ff'.repeat(256)), 2048);
    assert.equal(modulusBits('7f' + 'ff'.repeat(255)), 2047);
    assert.equal(modulusBits('01'), 1);
    assert.throws(() => modulusBits('0000'), /the modulus is zero/);
    assert.throws(() => modulusBits('0'), /hex in whole bytes/);
  });
});

describe('publicKeyAlgorithmFrom', () => {
  test('names the key types generate makes', () => {
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.113549.1.1.1', { bits: 3072 }), { algorithm: 'RSA', bits: 3072 });
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.10045.2.1', { curve: '1.3.132.0.34' }), {
      algorithm: 'EC',
      curve: 'P-384',
    });
    assert.deepEqual(publicKeyAlgorithmFrom('1.3.101.112', {}), { algorithm: 'ED25519' });
    assert.deepEqual(publicKeyAlgorithmFrom('2.16.840.1.101.3.4.3.19', {}), { algorithm: 'ML-DSA-87' });
  });

  test('names the others certificates carry', () => {
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.113549.1.1.10', { bits: 2048 }), {
      algorithm: 'RSA-PSS',
      bits: 2048,
    });
    assert.deepEqual(publicKeyAlgorithmFrom('1.3.101.113', {}), { algorithm: 'ED448' });
    // a key that signs without a separate hash takes no parameters: OpenSSL can't load one with them
    assert.deepEqual(publicKeyAlgorithmFrom('1.3.101.112', { parameters: '0500' }), {
      algorithm: 'other',
      oid: '1.3.101.112',
    });
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.10045.2.1', { curve: '1.3.36.3.3.2.8.1.1.7' }), {
      algorithm: 'EC',
      curve: 'brainpoolP256r1',
    });
    // a curve outside the table by its identifier, explicit parameters and unknown algorithms as other
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.10045.2.1', { curve: '1.3.132.0.33' }), {
      algorithm: 'EC',
      curve: '1.3.132.0.33',
    });
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.10045.2.1', {}), { algorithm: 'other', oid: '1.2.840.10045.2.1' });
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.113549.1.1.1', {}), {
      algorithm: 'other',
      oid: '1.2.840.113549.1.1.1',
    });
    assert.deepEqual(publicKeyAlgorithmFrom('1.2.840.10040.4.1', { bits: 2048 }), {
      algorithm: 'other',
      oid: '1.2.840.10040.4.1',
    });
  });
});

// The table tests pin each value, so a change is made on purpose; the values were checked against OpenSSL 3.5.5's
// object list, and the proof that both readers name keys and algorithms alike is in their differential tests.
describe('algorithm tables', () => {
  test('SIGNATURE_ALGORITHM_OIDS', () => {
    assert.deepEqual(SIGNATURE_ALGORITHM_OIDS, {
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
      md5WithRSAEncryption: '1.2.840.113549.1.1.4',
      sha1WithRSAEncryption: '1.2.840.113549.1.1.5',
      sha224WithRSAEncryption: '1.2.840.113549.1.1.14',
      'ecdsa-with-SHA1': '1.2.840.10045.4.1',
      'ecdsa-with-SHA224': '1.2.840.10045.4.3.1',
    });
  });

  test('PSS_PARAMETERS name the hash for the message and MGF1, and a salt as long as the hash', () => {
    // checked against what openssl req -x509 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest writes (3.5.5,
    // 2026-12-24); here each is taken apart, so a wrong byte fails without a second copy of the constant
    const hashOids = { sha256: '608648016503040201', sha384: '608648016503040202', sha512: '608648016503040203' };
    const salts = { sha256: '20', sha384: '30', sha512: '40' };
    for (const hash of HASHES) {
      const algorithm = `300d0609${hashOids[hash]}0500`;
      assert.equal(
        PSS_PARAMETERS[hash],
        `3034a00f${algorithm}a11c301a06092a864886f70d010108${algorithm}a2030201${salts[hash]}`,
      );
    }
  });

  test('PUBLIC_KEY_OIDS and CURVE_OIDS', () => {
    assert.deepEqual(PUBLIC_KEY_OIDS, {
      RSA: '1.2.840.113549.1.1.1',
      'RSA-PSS': '1.2.840.113549.1.1.10',
      EC: '1.2.840.10045.2.1',
      ED25519: '1.3.101.112',
      ED448: '1.3.101.113',
      'ML-DSA-44': '2.16.840.1.101.3.4.3.17',
      'ML-DSA-65': '2.16.840.1.101.3.4.3.18',
      'ML-DSA-87': '2.16.840.1.101.3.4.3.19',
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
    });
    assert.deepEqual(CURVE_OIDS, {
      'P-256': '1.2.840.10045.3.1.7',
      'P-384': '1.3.132.0.34',
      'P-521': '1.3.132.0.35',
      secp256k1: '1.3.132.0.10',
      brainpoolP256r1: '1.3.36.3.3.2.8.1.1.7',
      brainpoolP384r1: '1.3.36.3.3.2.8.1.1.11',
      brainpoolP512r1: '1.3.36.3.3.2.8.1.1.13',
    });
  });
});
