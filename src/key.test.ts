import assert from 'node:assert/strict';
import { createCipheriv, createHash, createPrivateKey, generateKeyPairSync, KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import {
  PASSPHRASE as DER_PASSPHRASE,
  NULL,
  derOf,
  integer,
  octets,
  oid,
  pbkdf2Key,
  pem as testPem,
  seq,
  tlv,
} from './test-der.ts';
import type { KeyType } from './key-encryption.ts';
import {
  CURVES,
  HASHES,
  HASH_BYTES,
  MAX_PASSPHRASE_BYTES,
  ML_DSA,
  checkKeyAlgorithm,
  checkKeyReference,
  checkPassphrase,
  checkSignatureOptions,
  DEFAULT_HASH,
  openCheckedKey,
  errorCode,
  chooseSignature,
  type SignatureOptions,
  type PublicKeyDetails,
} from './key.ts';

const STEP = 'sign';

function refusal(run: () => unknown): Refusal {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Refusal, `expected a refusal, got ${String(caught)}`);
  assert.equal(caught.code, 'INVALID_OPTION');
  assert.equal(caught.step, STEP);
  return caught;
}

function refuses(run: () => unknown, message: RegExp): void {
  assert.match(refusal(run).message, message);
}

const PASSPHRASE = 'pass phrase';

function plainPem(): string {
  return generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  }).privateKey;
}

function encryptedPem(): string {
  return generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: PASSPHRASE },
  }).privateKey;
}

/** A traditional RSA key with a Proc-Type: 4,ENCRYPTED header */
function legacyPem(): string {
  return generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: PASSPHRASE },
  }).privateKey;
}

/** The signing key as callers read it: from the public key */
function signingKey(publicKey: KeyObject): PublicKeyDetails {
  return { type: publicKey.asymmetricKeyType, details: publicKey.asymmetricKeyDetails ?? {} };
}

describe('checkKeyAlgorithm', () => {
  test('returns the key asked for, without the passphrase or signal', () => {
    assert.deepEqual(checkKeyAlgorithm(STEP, { algorithm: 'RSA', bits: 2048 }), { algorithm: 'RSA', bits: 2048 });
    assert.deepEqual(checkKeyAlgorithm(STEP, { algorithm: 'RSA', bits: 16384 }), { algorithm: 'RSA', bits: 16384 });
    for (const curve of CURVES) {
      assert.deepEqual(checkKeyAlgorithm(STEP, { algorithm: 'EC', curve }), { algorithm: 'EC', curve });
    }
    assert.deepEqual(checkKeyAlgorithm(STEP, { algorithm: 'ED25519' }), { algorithm: 'ED25519' });
    for (const algorithm of ML_DSA) {
      assert.deepEqual(checkKeyAlgorithm(STEP, { algorithm }), { algorithm });
    }
    assert.deepEqual(
      checkKeyAlgorithm(STEP, {
        algorithm: 'EC',
        curve: 'P-384',
        passphrase: 'x',
        signal: AbortSignal.timeout(1000),
      }),
      { algorithm: 'EC', curve: 'P-384' },
    );
    assert.deepEqual(checkKeyAlgorithm(STEP, { algorithm: 'ED25519', bits: undefined }), { algorithm: 'ED25519' });
  });

  test('refuses RSA sizes outside 2048 to 16384 bits', () => {
    for (const bits of [1024, 2047, 16385, 2048.5, '2048', undefined]) {
      refuses(
        () => checkKeyAlgorithm(STEP, { algorithm: 'RSA', bits }),
        /^sign: bits must be a whole number from 2048 to 16384, such as 3072$/,
      );
    }
  });

  test('refuses curves it does not support', () => {
    for (const curve of ['secp256k1', 'p-256', undefined]) {
      refuses(() => checkKeyAlgorithm(STEP, { algorithm: 'EC', curve }), /^sign: curve must be P-256, P-384, P-521$/);
    }
  });

  test('refuses a field that does not apply to the algorithm', () => {
    refuses(
      () => checkKeyAlgorithm(STEP, { algorithm: 'ED25519', bits: 256 }),
      /bits doesn't apply to ED25519 keys; leave it out/,
    );
    refuses(() => checkKeyAlgorithm(STEP, { algorithm: 'EC', curve: 'P-256', bits: 256 }), /bits doesn't apply to EC/);
    refuses(
      () => checkKeyAlgorithm(STEP, { algorithm: 'RSA', bits: 2048, curve: 'P-256' }),
      /curve doesn't apply to RSA keys/,
    );
    refuses(
      () => checkKeyAlgorithm(STEP, { algorithm: 'ML-DSA-65', curve: 'P-256' }),
      /curve doesn't apply to ML-DSA-65 keys/,
    );
  });

  test('refuses algorithms it does not support, and options it does not know', () => {
    for (const algorithm of ['DSA', 'rsa', 'Ed25519', 'ML-DSA-32']) {
      refuses(
        () => checkKeyAlgorithm(STEP, { algorithm }),
        new RegExp(
          `^sign: algorithm "${algorithm}" isn't supported; use RSA, EC, ED25519, ML-DSA-44, ML-DSA-65, ML-DSA-87$`,
        ),
      );
    }
    refuses(() => checkKeyAlgorithm(STEP, {}), /algorithm "undefined" isn't supported/);
    refuses(() => checkKeyAlgorithm(STEP, { algorithm: 'ED25519', passwrd: 'x' }), /options has no option "passwrd"/);
    for (const options of [undefined, null, 'RSA', ['RSA']]) {
      refuses(() => checkKeyAlgorithm(STEP, options), /^sign: options must be a plain object$/);
    }
  });
});

describe('checkPassphrase', () => {
  test('takes any well-formed text up to 1024 bytes', () => {
    assert.equal(MAX_PASSPHRASE_BYTES, 1024);
    for (const value of ['x', 'pass phrase $HOME "quoted"', 'x'.repeat(1024), 'é'.repeat(512), '😀']) {
      checkPassphrase(STEP, 'passphrase', value);
    }
  });

  test('refuses an empty one, one with NUL or a lone surrogate, and anything but text', () => {
    for (const value of ['', 'a\0b', 'a\ud800b', '\udc00', 5, undefined, null]) {
      refuses(() => {
        checkPassphrase(STEP, 'key.passphrase', value);
      }, /^sign: key\.passphrase must be a non-empty string$/);
    }
  });

  test('refuses one longer than OpenSSL reads, counted in bytes', () => {
    for (const value of ['x'.repeat(1025), 'é'.repeat(513)]) {
      refuses(() => {
        checkPassphrase(STEP, 'passphrase', value);
      }, /^sign: passphrase is longer than 1024 bytes, more than OpenSSL reads; use a shorter one$/);
    }
  });
});

describe('checkKeyReference', () => {
  const reference = (key: unknown) => checkKeyReference(STEP, 'ca.key', key);

  test('reads an unencrypted key with Node from the bytes checked, and returns it', () => {
    const pem = plainPem();
    const checked = reference({ pem: `\uFEFF${pem.replace(/\n/g, '\r\n')}` });
    assert.ok(!checked.encrypted);
    assert.equal(checked.type, 'pkcs8');
    assert.equal(checked.pem, pem);
    assert.deepEqual(checked.der, Buffer.from(pem.split('\n').slice(1, -2).join(''), 'base64'));
    assert.equal(checked.keyObject.type, 'private');
    assert.equal(checked.keyObject.asymmetricKeyType, 'ed25519');
  });

  test("returns an encrypted key's own block, written from its checked bytes, and its passphrase", () => {
    const encrypted = encryptedPem();
    // a key whose BEGIN line doesn't start its line isn't a key
    const plain = plainPem();
    for (const around of [` ${plain}`, `\t${plain}`, `# ${plain}`, 'trailing text\n', '']) {
      const checked = reference({ pem: encrypted + around, passphrase: PASSPHRASE });
      assert.ok(checked.encrypted);
      assert.equal(checked.type, 'pkcs8');
      assert.equal(checked.block, encrypted);
      assert.deepEqual(checked.der, Buffer.from(encrypted.split('\n').slice(1, -2).join(''), 'base64'));
      assert.equal(checked.passphrase, PASSPHRASE);
    }
  });

  test('refuses anything but a PEM private key', () => {
    for (const pem of ['not a key', 5, undefined, '']) {
      refuses(() => reference({ pem }), /^sign: ca\.key\.pem must be a private key in PEM form$/);
    }
    // a public key isn't a private one
    const publicPem = generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' } }).publicKey;
    refuses(() => reference({ pem: publicPem }), /^sign: ca\.key\.pem must be a private key in PEM form$/);
    refuses(() => reference('pem'), /^sign: ca\.key must be a plain object$/);
    refuses(
      () => reference({ pem: plainPem(), passwrd: 'x' }),
      /ca\.key has no option "passwrd"; the options are pem, passphrase/,
    );
  });

  test('refuses a PEM with more than one private key, encrypted or not', () => {
    const plain = plainPem();
    for (const [pem, passphrase] of [
      [encryptedPem() + plain, PASSPHRASE],
      [legacyPem() + plain, PASSPHRASE],
      [plain + plain, undefined],
    ] as const) {
      const key = passphrase === undefined ? { pem } : { pem, passphrase };
      assert.equal(refusal(() => reference(key)).message, 'sign: ca.key.pem holds 2 private keys; give exactly one');
    }
  });

  test('refuses an encrypted key without a passphrase, and a passphrase for a key that is not encrypted', () => {
    refuses(
      () => reference({ pem: encryptedPem() }),
      /^sign: ca\.key\.pem is encrypted; give its passphrase as ca\.key\.passphrase$/,
    );
    refuses(() => reference({ pem: legacyPem() }), /is encrypted; give its passphrase/);
    refuses(
      () => reference({ pem: plainPem(), passphrase: 'x' }),
      /^sign: ca\.key\.pem isn't encrypted; leave ca\.key\.passphrase out$/,
    );
    for (const passphrase of ['', 'a\0b', 'x'.repeat(1025)]) {
      refuses(() => reference({ pem: encryptedPem(), passphrase }), /^sign: ca\.key\.passphrase /);
    }
    // the header text before an unencrypted key doesn't make it encrypted
    refuses(
      () => reference({ pem: `Proc-Type: 4,ENCRYPTED\n${plainPem()}`, passphrase: PASSPHRASE }),
      /isn't encrypted/,
    );
  });

  test('returns a legacy encrypted key as PEM written with only its two headers', () => {
    const pem = legacyPem();
    const checked = reference({
      pem: pem.replace('Proc-Type: 4,ENCRYPTED', 'Proc-Type:\t4, ENCRYPTED '),
      passphrase: PASSPHRASE,
    });
    assert.ok(checked.encrypted);
    assert.equal(checked.type, 'pkcs1');
    assert.equal(checked.block, pem);
  });

  test("refuses a key Node can't read with its code only, never its message or cause", () => {
    // DER, but not a private key
    const broken = '-----BEGIN PRIVATE KEY-----\nMAwCAQAwBQYDK2VwBAA=\n-----END PRIVATE KEY-----\n';
    const error = refusal(() => reference({ pem: broken }));
    assert.equal(
      error.message,
      "sign: ca.key.pem couldn't be read as a private key (ERR_OSSL_UNSUPPORTED); give one private key in PEM form",
    );
    assert.equal(error.cause, undefined);
  });

  test('reads a malformed key in time that grows with its length only', () => {
    const started = performance.now();
    // just under the size cap, so each is read to its end
    refuses(() => reference({ pem: `-----BEGIN PRIVATE KEY-----\n${':'.repeat(65_000)}` }), /has no END line/);
    refuses(
      () => reference({ pem: `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${':\n'.repeat(32_000)}`, passphrase: 'x' }),
      /has no END line/,
    );
    refuses(
      () => reference({ pem: `-----BEGIN PRIVATE KEY-----\n${'A'.repeat(65_000)}\n-----END PRIVATE KEY-----\n` }),
      /longer than 76 characters/,
    );
    // and over it, refused before it is read
    refuses(() => reference({ pem: `-----BEGIN PRIVATE KEY-----\n${':'.repeat(300_000)}` }), /longer than the 65,536/);
    assert.ok(performance.now() - started < 5000);
  });
});

describe('checkSignatureOptions', () => {
  test('returns only what was asked for', () => {
    assert.deepEqual(checkSignatureOptions(STEP, undefined), {});
    assert.deepEqual(checkSignatureOptions(STEP, {}), {});
    for (const hash of HASHES) assert.deepEqual(checkSignatureOptions(STEP, { hash }), { hash });
    assert.deepEqual(checkSignatureOptions(STEP, { hash: 'sha384', padding: 'pss' }), {
      hash: 'sha384',
      padding: 'pss',
    });
    assert.deepEqual(checkSignatureOptions(STEP, { padding: 'pkcs1' }), { padding: 'pkcs1' });
  });

  test('refuses unknown hashes, paddings and options', () => {
    refuses(() => checkSignatureOptions(STEP, { padding: 'oaep' }), /^sign: signature\.padding must be pkcs1 or pss$/);
    refuses(
      () => checkSignatureOptions(STEP, { hash: 'sha1' }),
      /^sign: signature\.hash must be sha256 or sha384 or sha512$/,
    );
    refuses(() => checkSignatureOptions(STEP, { saltLength: 32 }), /signature has no option "saltLength"/);
    refuses(() => checkSignatureOptions(STEP, 'sha256'), /signature must be a plain object/);
  });
});

describe('chooseSignature', () => {
  const rsa = signingKey(generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey);
  const rsa1024 = signingKey(generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey);
  const pssOpen = signingKey(generateKeyPairSync('rsa-pss', { modulusLength: 2048 }).publicKey);
  const pssTiny = signingKey(generateKeyPairSync('rsa-pss', { modulusLength: 512 }).publicKey);
  const pssRestricted = (hashAlgorithm: string, mgf1HashAlgorithm: string, saltLength: number) =>
    signingKey(
      generateKeyPairSync('rsa-pss', {
        modulusLength: 2048,
        hashAlgorithm,
        mgf1HashAlgorithm,
        // Node takes a number; @types/node declares a string
        saltLength: saltLength as unknown as string,
      }).publicKey,
    );
  const ec = signingKey(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey);
  const ed25519 = signingKey(generateKeyPairSync('ed25519').publicKey);
  const choose = (signature: SignatureOptions, key: PublicKeyDetails) => chooseSignature(STEP, signature, key);

  test('RSA keys sign PKCS #1 v1.5 with sha256 by default, and say which parts were asked for', () => {
    assert.equal(rsa.type, 'rsa');
    assert.equal(DEFAULT_HASH, 'sha256');
    const pkcs1 = (hash: string, hashGiven: boolean, paddingGiven: boolean) => ({
      scheme: 'pkcs1',
      hash,
      hashGiven,
      paddingGiven,
    });
    assert.deepEqual(choose({}, rsa), pkcs1('sha256', false, false));
    assert.deepEqual(choose({ hash: 'sha384' }, rsa), pkcs1('sha384', true, false));
    assert.deepEqual(choose({ padding: 'pkcs1' }, rsa), pkcs1('sha256', false, true));
    assert.deepEqual(choose({ padding: 'pkcs1', hash: 'sha512' }, rsa), pkcs1('sha512', true, true));
    assert.deepEqual(choose({ hash: 'sha256' }, rsa), pkcs1('sha256', true, false));
  });

  test('RSA keys sign PSS when asked, with sha256 unless another hash is asked for', () => {
    assert.deepEqual(choose({ padding: 'pss' }, rsa), { scheme: 'pss', hash: 'sha256', key: 'rsa' });
    for (const hash of HASHES) {
      assert.deepEqual(choose({ padding: 'pss', hash }, rsa), { scheme: 'pss', hash, key: 'rsa' });
    }
    // without the key's size, there is nothing to check it against
    assert.deepEqual(choose({ padding: 'pss', hash: 'sha512' }, { type: 'rsa', details: {} }), {
      scheme: 'pss',
      hash: 'sha512',
      key: 'rsa',
    });
  });

  test('refuses PSS with a hash too long for the key', () => {
    refuses(
      () => choose({ padding: 'pss', hash: 'sha512' }, rsa1024),
      /^sign: signature\.hash sha512 is too long for PSS with this 1024-bit RSA key; use a shorter signature\.hash, or a key of 2048 bits or more$/,
    );
    assert.deepEqual(choose({ padding: 'pss', hash: 'sha384' }, rsa1024), {
      scheme: 'pss',
      hash: 'sha384',
      key: 'rsa',
    });
    // a key restricted to PSS without parameters signs with sha256 unless asked otherwise
    assert.equal(pssTiny.details.modulusLength, 512);
    refuses(
      () => choose({}, pssTiny),
      /^sign: this 512-bit RSA key is too small for PSS with sha256; use a key of 2048 bits or more$/,
    );
    refuses(
      () => choose({ hash: 'sha256' }, pssTiny),
      /signature\.hash sha256 is too long for PSS with this 512-bit RSA key/,
    );
    // the room PSS needs is two hashes and two bytes
    assert.equal(2 * HASH_BYTES.sha512 + 2, 130);
  });

  test('a key restricted to PSS without parameters signs PSS like an RSA key asked for it', () => {
    assert.equal(pssOpen.type, 'rsa-pss');
    assert.equal(pssOpen.details.hashAlgorithm, undefined);
    for (const signature of [{}, { padding: 'pss' }] as SignatureOptions[]) {
      assert.deepEqual(choose(signature, pssOpen), { scheme: 'pss', hash: 'sha256', key: 'restricted' });
    }
    assert.deepEqual(choose({ hash: 'sha384' }, pssOpen), { scheme: 'pss', hash: 'sha384', key: 'restricted' });
    refuses(
      () => choose({ padding: 'pkcs1' }, pssOpen),
      /^sign: signature\.padding 'pkcs1' can't be used with this RSA key, which is restricted to PSS signatures; leave signature\.padding out, or use 'pss'$/,
    );
  });

  test('a key restricted to allowed PSS parameters signs with its own hash', () => {
    for (const hash of HASHES) {
      const key = pssRestricted(hash, hash, HASH_BYTES[hash]);
      for (const signature of [{}, { padding: 'pss' }, { hash }] as SignatureOptions[]) {
        assert.deepEqual(choose(signature, key), { scheme: 'pss', hash, key: 'restrictedWithParameters' });
      }
    }
    const sha384 = pssRestricted('sha384', 'sha384', 48);
    refuses(
      () => choose({ hash: 'sha256' }, sha384),
      /^sign: this RSA-PSS key is restricted to sha384; use signature\.hash 'sha384', or leave it out$/,
    );
    refuses(() => choose({ padding: 'pkcs1' }, sha384), /signature\.padding 'pkcs1' can't be used with this RSA key/);
  });

  test('refuses a key restricted to PSS parameters the CA/Browser Forum does not allow, even when nothing is asked', () => {
    for (const [[hash, mgf1, salt], described] of [
      [['sha256', 'sha512', 32], 'sha256 with MGF1 sha512 and a 32-byte salt'],
      [['sha256', 'sha256', 20], 'sha256 with MGF1 sha256 and a 20-byte salt'],
      [['sha1', 'sha1', 20], 'sha1 with MGF1 sha1 and a 20-byte salt'],
      [['sha384', 'sha1', 48], 'sha384 with MGF1 sha1 and a 48-byte salt'],
      [['sha512', 'sha512', 32], 'sha512 with MGF1 sha512 and a 32-byte salt'],
    ] as const) {
      const key = pssRestricted(hash, mgf1, salt);
      for (const signature of [{}, { padding: 'pss' }, { hash: 'sha256' }] as SignatureOptions[]) {
        refuses(
          () => choose(signature, key),
          new RegExp(
            `^sign: this RSA-PSS key is restricted to ${described}, which isn't an encoding the CA/Browser Forum allows; use an RSA key, or one restricted to sha256, sha384 or sha512 for both with a salt as long as the hash$`,
          ),
        );
      }
    }
    // parameters Node couldn't read say so
    refuses(
      () => choose({}, { type: 'rsa-pss', details: { hashAlgorithm: 'sha256' } }),
      /restricted to sha256 with MGF1 unknown and a unknown-byte salt/,
    );
  });

  test('a key restricted to allowed PSS parameters still needs room for them', () => {
    refuses(
      () =>
        choose(
          {},
          {
            type: 'rsa-pss',
            details: { modulusLength: 1024, hashAlgorithm: 'sha512', mgf1HashAlgorithm: 'sha512', saltLength: 64 },
          },
        ),
      /^sign: this 1024-bit RSA key is too small for PSS with sha512; use a key of 2048 bits or more$/,
    );
  });

  test('EC keys take a hash, never a padding', () => {
    assert.equal(ec.type, 'ec');
    // sha256 whatever the curve, as OpenSSL signs: P-384 and P-521 too
    for (const curve of ['P-256', 'P-384', 'P-521']) {
      const key = signingKey(generateKeyPairSync('ec', { namedCurve: curve }).publicKey);
      assert.deepEqual(choose({}, key), { scheme: 'ecdsa', hash: 'sha256', hashGiven: false }, curve);
    }
    assert.deepEqual(choose({ hash: 'sha384' }, ec), { scheme: 'ecdsa', hash: 'sha384', hashGiven: true });
    for (const padding of ['pss', 'pkcs1'] as const) {
      refuses(
        () => choose({ padding }, ec),
        /^sign: signature\.padding applies only to RSA keys, and this is a ec key; leave signature\.padding out$/,
      );
    }
  });

  test('keys that sign without a separate hash take neither a hash nor a padding', () => {
    // Node 24.11 and later, which the package requires, make ML-DSA keys
    const keys: PublicKeyDetails[] = [ed25519, signingKey(generateKeyPairSync('ml-dsa-44' as 'ed25519').publicKey)];
    for (const key of keys) {
      assert.ok(key.type !== undefined);
      assert.deepEqual(choose({}, key), { scheme: 'pure', type: key.type });
      refuses(
        () => choose({ hash: 'sha256' }, key),
        new RegExp(
          `^sign: signature\\.hash applies only to RSA and EC keys, and this is a ${key.type} key, which signs without a separate hash; leave signature\\.hash out$`,
        ),
      );
      refuses(
        () => choose({ padding: 'pss' }, key),
        new RegExp(
          `^sign: signature\\.padding applies only to RSA keys, and this is a ${key.type} key; leave signature\\.padding out$`,
        ),
      );
    }
  });

  test('a key Node cannot read is another type, which takes neither a hash nor a padding', () => {
    const unknown: PublicKeyDetails = { type: undefined, details: {} };
    assert.deepEqual(choose({}, unknown), { scheme: 'pure', type: undefined });
    refuses(
      () => choose({ hash: 'sha256' }, unknown),
      /signature\.hash applies only to RSA and EC keys, and this is another type, which signs without a separate hash/,
    );
    refuses(
      () => choose({ padding: 'pkcs1' }, unknown),
      /signature\.padding applies only to RSA keys, and this is another type; leave signature\.padding out/,
    );
  });
});

/** DER encrypted as a traditional key (Proc-Type: 4,ENCRYPTED, AES-256-CBC) with the passphrase 'pass' */
function traditionalPem(der: Buffer, label: string): string {
  const salt = Buffer.alloc(8, 1);
  const first = createHash('md5').update('pass').update(salt).digest();
  const second = createHash('md5').update(first).update('pass').update(salt).digest();
  const iv = Buffer.concat([salt, Buffer.alloc(8, 2)]);
  const cipher = createCipheriv('aes-256-cbc', Buffer.concat([first, second]), iv);
  const body = Buffer.concat([cipher.update(der), cipher.final()]).toString('base64');
  return [
    `-----BEGIN ${label}-----`,
    'Proc-Type: 4,ENCRYPTED',
    `DEK-Info: AES-256-CBC,${iv.toString('hex').toUpperCase()}`,
    '',
    ...(body.match(/.{1,64}/g) ?? []),
    `-----END ${label}-----`,
    '',
  ].join('\n');
}

describe('openCheckedKey', () => {
  /**
   * An EC P-256 key encrypted with `right`, fixed so that `wrong` always fails the same way: a wrong passphrase
   * leaves valid CBC padding about one time in 300 with a key made fresh, and then fails with another code
   */
  const FIXTURE = {
    pem: [
      '-----BEGIN ENCRYPTED PRIVATE KEY-----',
      'MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBC6+O1p18RuqxpuXCf3',
      'zXECAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQFpT8Tm7T+yHdIIZ+',
      'A5n6mwSBkIUtwNEjj4SVhDzBUO3EAXVgUqO2ED+hNo5pTJeog1vlbZiDTUTRfZHl',
      'c4Zz6UZ7GKsyCfL5yEvEATU7hw4UeFafKpA3fe5kpU2GG+xffYxrzwdjPfpd6LfB',
      'kRy9Le19OerD6b4gjoQ0/71ATXMgbV0Q9KZFAwrmaARit/3yW1SJgAwUOEi8lZj0',
      'vD0FVmU4yQ==',
      '-----END ENCRYPTED PRIVATE KEY-----',
      '',
    ].join('\n'),
    right: 'the right passphrase',
    wrong: 'the wrong passphrase',
  };
  const open = (key: unknown) => openCheckedKey(STEP, 'ca.key', checkKeyReference(STEP, 'ca.key', key));

  test('opens an encrypted key with its passphrase, and gives the same key for an unencrypted one', () => {
    const key = open({ pem: FIXTURE.pem, passphrase: FIXTURE.right });
    assert.equal(key.asymmetricKeyType, 'ec');
    const plain = key.export({ type: 'pkcs8', format: 'pem' }) as string;
    const checked = checkKeyReference(STEP, 'key', { pem: plain });
    assert.ok(!checked.encrypted);
    assert.ok(openCheckedKey(STEP, 'key', checked).equals(checked.keyObject));
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const traditional = rsa.export({ type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pass' });
    assert.ok(open({ pem: traditional, passphrase: 'pass' }).equals(rsa));
  });

  test('refuses every failure with one text that names only the code, and no cause', () => {
    const error = refusal(() => open({ pem: FIXTURE.pem, passphrase: FIXTURE.wrong }));
    assert.equal(
      error.message,
      "sign: ca.key.pem couldn't be read with ca.key.passphrase (ERR_OSSL_BAD_DECRYPT); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
    assert.equal(error.cause, undefined);
    // decrypted, but not a key node:crypto reads: a traditional key around an EncryptedPrivateKeyInfo
    const nested = traditionalPem(derOf(pbkdf2Key(60_000_000n)), 'RSA PRIVATE KEY');
    assert.equal(
      refusal(() => open({ pem: nested, passphrase: 'pass' })).message,
      "sign: ca.key.pem couldn't be read with ca.key.passphrase (ERR_OSSL_UNSUPPORTED); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
  });

  test('opens an encrypted PKCS#8 key from its DER and a traditional one from its block, never the other', () => {
    const checked = checkKeyReference(STEP, 'ca.key', { pem: FIXTURE.pem, passphrase: FIXTURE.right });
    assert.ok(checked.encrypted);
    // each field is the only one read: the other, made unreadable, changes nothing
    assert.equal(openCheckedKey(STEP, 'ca.key', { ...checked, block: 'not PEM' }).asymmetricKeyType, 'ec');
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const traditional = checkKeyReference(STEP, 'ca.key', {
      pem: rsa.export({ type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pass' }),
      passphrase: 'pass',
    });
    assert.ok(traditional.encrypted);
    assert.ok(openCheckedKey(STEP, 'ca.key', { ...traditional, der: Buffer.from('30', 'hex') }).equals(rsa));
  });

  test("refuses a key decrypting gives that can't sign here, as an unencrypted one is refused", () => {
    const fixture = (name: string) => readFileSync(new URL(`../fixtures/keys/${name}.pem`, import.meta.url), 'utf8');
    // a DH key behind 1 iteration: the cost cap lets it through, and it is refused once open
    const dh = pbkdf2Key(1n, { real: true, plaintext: derOf(fixture('dh')) });
    assert.equal(
      refusal(() => open({ pem: dh, passphrase: DER_PASSPHRASE })).message,
      "sign: ca.key.pem holds a DH key (1.2.840.113549.1.3.1), which can't be used here; give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
    const multiPrime = createPrivateKey(fixture('rsa-3-primes'));
    for (const type of ['pkcs1', 'pkcs8'] as const) {
      const text = multiPrime.export({ type, format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pass' });
      assert.equal(
        refusal(() => open({ pem: text, passphrase: 'pass' })).message,
        "sign: ca.key.pem holds a multi-prime RSA key, which can't be used here; give an RSA key with two primes, as OpenSSL makes by default",
      );
    }
    // an EC key on a curve that can't be used, and SM2, which node:crypto opens as a key of no type
    for (const [plaintext, curve] of [
      [
        generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).privateKey.export({ type: 'pkcs8', format: 'der' }),
        '1.3.132.0.10',
      ],
      [derOf(fixture('sm2')), '1.2.156.10197.1.301'],
    ] as const) {
      const text = pbkdf2Key(1n, { real: true, plaintext });
      assert.equal(
        refusal(() => open({ pem: text, passphrase: DER_PASSPHRASE })).message,
        `sign: ca.key.pem holds an EC key on the curve ${curve}, which can't be used here; give a key on P-256, P-384 or P-521`,
      );
    }
    const x448 = generateKeyPairSync('x448').privateKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'pass',
    });
    assert.match(refusal(() => open({ pem: x448, passphrase: 'pass' })).message, /holds a X448 key \(1\.3\.101\.111\)/);
  });

  test("refuses a key node:crypto opens but can't write, plain or encrypted, with its code only", () => {
    const P256 = '1.2.840.10045.3.1.7';
    const ecKey = (scalar: Buffer, publicKey?: Buffer, curve?: string) =>
      seq(
        integer(1n),
        octets(scalar),
        ...(curve === undefined ? [] : [tlv(0xa0, oid(curve))]),
        ...(publicKey === undefined ? [] : [tlv(0xa1, tlv(0x03, Buffer.from([0]), publicKey))]),
      );
    const ecPkcs8 = (inner: Buffer) => seq(integer(0n), seq(oid('1.2.840.10045.2.1'), oid(P256)), octets(inner));
    const scalar = Buffer.alloc(32, 7);
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'der' });
    const hash = (name: string) => seq(oid(name), NULL);
    const MD5 = '1.2.840.113549.2.5';
    const SHA256 = '2.16.840.1.101.3.4.2.1';
    const pss = (digest: string, ...rest: Buffer[]) =>
      seq(
        integer(0n),
        seq(
          oid('1.2.840.113549.1.1.10'),
          seq(tlv(0xa0, hash(digest)), tlv(0xa1, seq(oid('1.2.840.113549.1.1.8'), hash(digest))), ...rest),
        ),
        octets(rsa),
      );
    // known ones: the point at infinity as the public key, an RSA-PSS key
    // restricted to MD5, to a negative salt length, or to trailer field 2
    const crafted: [string, Buffer, KeyType, string][] = [
      ['EC, a one-byte public key', ecPkcs8(ecKey(scalar, Buffer.from([0]))), 'pkcs8', 'ERR_OSSL_EC_INVALID_FORM'],
      ['SEC1, a one-byte public key', ecKey(scalar, Buffer.from([0]), P256), 'sec1', 'ERR_OSSL_EC_INVALID_FORM'],
      ['RSA-PSS, MD5', pss(MD5, tlv(0xa2, integer(16n))), 'pkcs8', 'error'],
      [
        'RSA-PSS, a negative salt',
        pss(SHA256, tlv(0xa2, tlv(0x02, Buffer.from([0xff])))),
        'pkcs8',
        'ERR_OSSL_RSA_INVALID_SALT_LENGTH',
      ],
      [
        'RSA-PSS, trailer 2',
        pss(SHA256, tlv(0xa2, integer(32n)), tlv(0xa3, integer(2n))),
        'pkcs8',
        'ERR_OSSL_RSA_INVALID_TRAILER',
      ],
    ];
    const LABELS: Record<KeyType, string> = { pkcs8: 'PRIVATE KEY', sec1: 'EC PRIVATE KEY', pkcs1: 'RSA PRIVATE KEY' };
    // a 64-byte P-256 scalar, encrypted: refused plain before node:crypto reads it, but an encrypted one is
    // opened first, and node:crypto can't write it
    const longScalar = ecPkcs8(ecKey(Buffer.alloc(64, 7)));
    for (const key of [
      { pem: pbkdf2Key(1n, { real: true, plaintext: longScalar }), passphrase: DER_PASSPHRASE },
      { pem: traditionalPem(ecKey(Buffer.alloc(64, 7), undefined, P256), 'EC PRIVATE KEY'), passphrase: 'pass' },
    ]) {
      const error = refusal(() => open(key));
      assert.equal(
        error.message,
        "sign: node:crypto opened ca.key.pem but can't write its key (ERR_OSSL_EC_BUFFER_TOO_SMALL), so it can't be used here; give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key as OpenSSL writes it",
      );
    }
    for (const [name, der, type, code] of crafted) {
      const text = `sign: node:crypto opened ca.key.pem but can't write its key (${code}), so it can't be used here; give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key as OpenSSL writes it`;
      const keys = [
        { pem: testPem(der, LABELS[type]) },
        type === 'pkcs8'
          ? { pem: pbkdf2Key(1n, { real: true, plaintext: der }), passphrase: DER_PASSPHRASE }
          : { pem: traditionalPem(der, LABELS[type]), passphrase: 'pass' },
      ];
      for (const key of keys) {
        // checkKeyReference reads it, and node:crypto opens it: only writing it fails
        const checked = checkKeyReference(STEP, 'ca.key', key);
        if (!checked.encrypted) assert.throws(() => checked.keyObject.export({ type: 'pkcs8', format: 'der' }));
        const error = refusal(() => openCheckedKey(STEP, 'ca.key', checked));
        assert.equal(error.message, text, name);
        assert.equal(error.cause, undefined, name);
      }
    }
  });

  test('refuses an EC key whose private value is no key on its curve, once node:crypto has opened it too', () => {
    const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const text =
      "sign: ca.key.pem holds an EC private key that isn't from 1 to one less than P-256's order, so it isn't a key on P-256; give a key generated on P-256, as openssl genpkey makes one";
    for (const value of [0n, n, n + 1n]) {
      const scalar = Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
      const sec1 = seq(integer(1n), octets(scalar), tlv(0xa0, oid('1.2.840.10045.3.1.7')));
      const pkcs8 = seq(integer(0n), seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), octets(sec1));
      // node:crypto opens and writes such a key: only the check refuses it, given plain, encrypted, or already open
      const keyObject = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' });
      assert.equal(refusal(() => open({ pem: testPem(pkcs8, 'PRIVATE KEY') })).message, text);
      assert.equal(
        refusal(() => open({ pem: pbkdf2Key(1n, { real: true, plaintext: pkcs8 }), passphrase: DER_PASSPHRASE }))
          .message,
        text,
      );
      assert.equal(
        refusal(() => open({ pem: traditionalPem(sec1, 'EC PRIVATE KEY'), passphrase: 'pass' })).message,
        text,
      );
      assert.equal(
        refusal(() => openCheckedKey(STEP, 'ca.key', { encrypted: false, keyObject } as never)).message,
        text,
      );
    }
  });

  test('opens an EC key written with a zero before its private key, plain and encrypted, on each curve', () => {
    for (const [curve, n, length] of [
      ['1.2.840.10045.3.1.7', 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n, 32],
      [
        '1.3.132.0.34',
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
        48,
      ],
      [
        '1.3.132.0.35',
        0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
        66,
      ],
    ] as const) {
      // n - 1 in 33, 49 or 67 bytes, a zero first, as a writer that takes it for a signed INTEGER puts it
      const scalar = Buffer.from((n - 1n).toString(16).padStart((length + 1) * 2, '0'), 'hex');
      const sec1 = seq(integer(1n), octets(scalar), tlv(0xa0, oid(curve)));
      const pkcs8 = seq(integer(0n), seq(oid('1.2.840.10045.2.1'), oid(curve)), octets(sec1));
      const key = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' });
      for (const given of [
        { pem: testPem(sec1, 'EC PRIVATE KEY') },
        { pem: testPem(pkcs8, 'PRIVATE KEY') },
        { pem: pbkdf2Key(1n, { real: true, plaintext: pkcs8 }), passphrase: DER_PASSPHRASE },
        { pem: traditionalPem(sec1, 'EC PRIVATE KEY'), passphrase: 'pass' },
      ]) {
        assert.ok(open(given).equals(key), curve);
      }
    }
  });

  test("errorCode gives node:crypto's code only as node:crypto writes one, for a consumer's own refusals", () => {
    const thrown = (code: unknown) => Object.assign(new Error('MIGHT QUOTE THE KEY'), { code });
    assert.equal(errorCode(thrown('ERR_OSSL_BAD_DECRYPT')), 'ERR_OSSL_BAD_DECRYPT');
    for (const code of ['A', 'E'.repeat(64), 'ERR_OSSL_123']) assert.equal(errorCode(thrown(code)), code);
    for (const value of [
      thrown('x\ny'),
      thrown('ERR_OSSL_BAD_DECRYPT\n'),
      thrown('ERR_OSSL_BAD_DECRYPT\u2028'),
      thrown(''),
      thrown('E'.repeat(65)),
      thrown('err_ossl_bad_decrypt'),
      thrown('ERR-OSSL'),
      thrown(7),
      new Error('no code'),
      null,
      undefined,
      'a string',
      {
        get code(): string {
          throw new Error('a code that throws');
        },
      },
    ]) {
      assert.equal(errorCode(value), 'error');
    }
  });

  test('opens ML-DSA-65 in each form OpenSSL writes, plain and encrypted', () => {
    // seed-priv is OpenSSL's default; the others are what ml-dsa.output_formats makes, each with its own private key
    // bytes, which checkKeyDer doesn't read and node:crypto must
    for (const form of ['seed-priv', 'priv-only', 'seed-only', 'oqskeypair', 'bare-seed', 'bare-priv']) {
      const text = readFileSync(new URL(`../fixtures/keys/ml-dsa-65-${form}.pem`, import.meta.url), 'utf8');
      const key = createPrivateKey(text);
      assert.equal(key.asymmetricKeyType, 'ml-dsa-65', form);
      assert.ok(open({ pem: text }).equals(key), form);
      // encrypted from the same bytes, so the form is kept
      const encrypted = pbkdf2Key(2048n, { real: true, plaintext: derOf(text) });
      assert.ok(open({ pem: encrypted, passphrase: DER_PASSPHRASE }).equals(key), form);
    }
  });

  test('opens SLH-DSA keys, plain and encrypted', () => {
    for (const name of ['slh-dsa-sha2-128s', 'slh-dsa-shake-128f']) {
      const text = readFileSync(new URL(`../fixtures/keys/${name}.pem`, import.meta.url), 'utf8');
      const key = createPrivateKey(text);
      assert.ok(open({ pem: text }).equals(key), name);
      const encrypted = key.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pass' });
      assert.ok(open({ pem: encrypted, passphrase: 'pass' }).equals(key), name);
    }
  });

  test("names node:crypto's code for what isn't a key, and never its message", () => {
    // decrypted, but an INTEGER: OpenSSL's ASN.1 decoder refuses it with its own code
    const integerKey = pbkdf2Key(1n, { real: true, plaintext: integer(1n) });
    assert.equal(
      refusal(() => open({ pem: integerKey, passphrase: DER_PASSPHRASE })).message,
      "sign: ca.key.pem couldn't be read with ca.key.passphrase (ERR_OSSL_ASN1_WRONG_TAG); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
    // an error without a code, with an empty one, or one node:crypto never writes: its message, which could quote the
    // key, is never shown, and a code is shown only as node:crypto writes one, so a caller's can't forge a line
    const ed25519 = generateKeyPairSync('ed25519').privateKey;
    for (const thrown of [
      new Error('MIGHT QUOTE THE KEY'),
      Object.assign(new Error('MIGHT QUOTE THE KEY'), { code: '' }),
      Object.assign(new Error('MIGHT QUOTE THE KEY'), { code: 'ERR_X\nsign: forged' }),
      // a good code with a line terminator after it, which $ must not match before
      ...['\n', '\r', '\r\n', '\u2028', '\u2029'].map((end) =>
        Object.assign(new Error('MIGHT QUOTE THE KEY'), { code: `ERR_OSSL_BAD_DECRYPT${end}` }),
      ),
      Object.assign(new Error('MIGHT QUOTE THE KEY'), { code: 'err_lowercase' }),
      Object.assign(new Error('MIGHT QUOTE THE KEY'), { code: 'E'.repeat(65) }),
      {
        get code(): string {
          throw new Error('a code that throws');
        },
      },
      null,
    ]) {
      const keyObject = createPrivateKey(ed25519.export({ type: 'pkcs8', format: 'pem' }));
      Object.defineProperty(keyObject, 'export', {
        value: () => {
          // the values a caller's code could throw, not all of them errors
          // eslint-disable-next-line @typescript-eslint/only-throw-error
          throw thrown;
        },
      });
      const error = refusal(() => openCheckedKey(STEP, 'ca.key', { encrypted: false, keyObject } as never));
      assert.equal(
        error.message,
        "sign: node:crypto opened ca.key.pem but can't write its key (error), so it can't be used here; give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key as OpenSSL writes it",
      );
      assert.equal(error.cause, undefined);
    }
  });

  test('checks what node:crypto writes of an unencrypted key too, and gives back only the key it checked', () => {
    const fixture = (name: string) => readFileSync(new URL(`../fixtures/keys/${name}.pem`, import.meta.url), 'utf8');
    // a forged result with a DH key, which checkKeyReference would have refused: openCheckedKey refuses it itself
    const dh = createPrivateKey(fixture('dh'));
    assert.equal(
      refusal(() => openCheckedKey(STEP, 'ca.key', { encrypted: false, keyObject: dh } as never)).message,
      "sign: ca.key.pem holds a DH key (1.2.840.113549.1.3.1), which can't be used here; give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
    // the DH key again, with its own export answering for an Ed25519 key: what is checked is what is given back
    const ed25519 = generateKeyPairSync('ed25519').privateKey;
    const disguised = createPrivateKey(fixture('dh'));
    Object.defineProperty(disguised, 'export', { value: () => ed25519.export({ type: 'pkcs8', format: 'der' }) });
    const given = openCheckedKey(STEP, 'ca.key', { encrypted: false, keyObject: disguised } as never);
    assert.ok(given.equals(ed25519));
    // an export that answers with something other than bytes
    const odd = createPrivateKey(ed25519.export({ type: 'pkcs8', format: 'pem' }));
    Object.defineProperty(odd, 'export', { value: () => 'not bytes' });
    assert.match(
      refusal(() => openCheckedKey(STEP, 'ca.key', { encrypted: false, keyObject: odd } as never)).message,
      /can't write its key \(error\)/,
    );
  });

  test('reads each field once, inside one try, so a forged object gives a refusal and nothing unchecked', () => {
    const text = 'sign: ca.key must be a key checkKeyReference returned; give its result as it is';
    const checked = checkKeyReference(STEP, 'ca.key', { pem: FIXTURE.pem, passphrase: FIXTURE.right });
    const ed25519 = generateKeyPairSync('ed25519').privateKey;
    const dh = createPrivateKey(readFileSync(new URL('../fixtures/keys/dh.pem', import.meta.url), 'utf8'));
    const boom = (): never => {
      throw new Error('boom');
    };
    const forged: unknown[] = [
      Object.defineProperty({}, 'encrypted', { get: boom, enumerable: true }),
      Object.defineProperty({ encrypted: false }, 'keyObject', { get: boom }),
      Object.defineProperty({ ...checked }, 'passphrase', { get: boom }),
      Object.defineProperty({ ...checked }, 'type', { get: boom }),
      Object.defineProperty({ ...checked }, 'der', { get: boom }),
      { encrypted: false, keyObject: new Proxy({}, { getPrototypeOf: boom }) },
      { encrypted: false, keyObject: Object.create(KeyObject.prototype, { type: { value: 'private' } }) as unknown },
      // a Proxy over a look-alike, whose get trap answers the reads a type getter makes, and one over a real key:
      // isProxy refuses both, and Node 24's getter checks its receiver too ("must be of type KeyObject")
      {
        encrypted: false,
        keyObject: new Proxy(Object.create(KeyObject.prototype) as object, {
          get: (target, property) =>
            typeof property === 'symbol' ? 'private' : (Reflect.get(target, property) as unknown),
        }),
      },
      { encrypted: false, keyObject: new Proxy(ed25519, {}) },
      // an encrypted key of a type checkKeyReference never gives, or of a traditional type without its block
      { ...checked, type: 'anything' },
      { ...checked, type: 'sec1', block: undefined },
      new Proxy({}, { get: boom }),
    ];
    for (const value of forged) {
      assert.equal(refusal(() => openCheckedKey(STEP, 'ca.key', value as never)).message, text);
    }
    // each field is read once: a getter that answers a good key first and a DH key after is never asked twice
    let reads = 0;
    const changing = Object.defineProperty({ encrypted: false }, 'keyObject', {
      get: () => {
        reads += 1;
        return reads === 1 ? ed25519 : dh;
      },
    });
    assert.ok(openCheckedKey(STEP, 'ca.key', changing as never).equals(ed25519));
    assert.equal(reads, 1);
  });

  test('refuses anything but what checkKeyReference returned, with a refusal and not a TypeError', () => {
    const checked = checkKeyReference(STEP, 'ca.key', { pem: FIXTURE.pem, passphrase: FIXTURE.right });
    const text = 'ca.key must be a key checkKeyReference returned; give its result as it is';
    for (const value of [
      null,
      undefined,
      {},
      'pem',
      { encrypted: false },
      { encrypted: false, keyObject: {} },
      { ...checked, passphrase: undefined },
      { ...checked, der: 'not bytes' },
      { ...checked, type: 'pkcs1', block: undefined },
      { ...checked, encrypted: 'yes' },
      { encrypted: false, keyObject: generateKeyPairSync('ed25519').publicKey },
    ]) {
      assert.equal(refusal(() => openCheckedKey(STEP, 'ca.key', value as never)).message, `sign: ${text}`);
    }
  });
});
