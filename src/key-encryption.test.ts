import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  createCipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { checkKeyReference } from './key.ts';
import { readFileSync } from 'node:fs';
import {
  MAX_KEY_ITERATIONS,
  MAX_KEY_PEM_BYTES,
  MAX_KEY_WORK,
  MAX_RSA_BITS,
  MAX_SCRYPT_WORK,
  SIGNING_KEY_OIDS,
  checkKeyDer,
  readKeyBlock,
} from './key-encryption.ts';
import {
  AES128_CBC,
  HMAC,
  NULL,
  PASSPHRASE,
  PBES2,
  PBKDF2,
  PKCS12_3DES,
  SCRYPT,
  derOf,
  elements,
  integer,
  octets,
  oid,
  pbkdf2Key,
  pem,
  saltIterationsKey,
  scryptKey,
  seq,
  tlv,
} from './test-der.ts';

const STEP = 'read public key';

function refusal(run: () => unknown): Refusal {
  try {
    run();
  } catch (error) {
    assert.ok(error instanceof Refusal, String(error));
    return error;
  }
  assert.fail('expected a refusal');
}

function read(text: unknown) {
  return readKeyBlock(STEP, 'key.pem', text);
}

/** The reason readKeyBlock refuses `text` with */
function reason(text: unknown): string {
  return refusal(() => read(text)).reason;
}

/** An EncryptedPrivateKeyInfo with PBES2, this KDF and AES-128-CBC */
function pbes2Key(kdf: Buffer): string {
  return pem(seq(seq(oid(PBES2), seq(kdf, seq(oid(AES128_CBC), octets(randomBytes(16))))), octets(randomBytes(32))));
}

const NOT_PEM = "key.pem's private key isn't PEM as OpenSSL writes it: ";

/** A key asking for 0x7FFFFFFF iterations, minutes of work: every test that reads it would time out if it decrypted */
const COSTLY = pbkdf2Key(0x7fffffffn);
const COSTLY_BODY = COSTLY.split('\n').slice(1, -2);
/** A 1-iteration PBES1 key, the cheap key a reader that decodes leniently could see in place of the costly one */
const CHEAP_BASE64 = 'MBcwEwYJKoZIhvcNAQUDMAYEAQACAQEEAA==';
const wrapped = (...lines: string[]) =>
  ['-----BEGIN ENCRYPTED PRIVATE KEY-----', ...lines, '-----END ENCRYPTED PRIVATE KEY-----', ''].join('\n');

describe('readKeyBlock: the bytes checked are the bytes returned', () => {
  test('returns the key as written, and the same block and DER however it is wrapped', () => {
    const written = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: PASSPHRASE,
    }) as string;
    const certificate = pem(seq(integer(1n)), 'CERTIFICATE');
    for (const text of [
      written,
      written.replace(/\n/g, '\r\n'),
      `\uFEFF${written}`,
      `${certificate}some text\n${written}trailing text`,
    ]) {
      assert.deepEqual(read(text), { type: 'pkcs8', encrypted: true, der: derOf(written), block: written });
    }
    assert.equal(createPrivateKey({ key: read(written).block, passphrase: PASSPHRASE }).asymmetricKeyType, 'ec');
  });

  test('reads unencrypted PKCS#8, PKCS#1 and SEC1 keys, and nothing else', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    for (const [key, type] of [
      [rsa, 'pkcs8'],
      [rsa, 'pkcs1'],
      [ec, 'sec1'],
    ] as const) {
      const text = key.export({ type, format: 'pem' }) as string;
      assert.deepEqual(read(text), { type, encrypted: false, der: derOf(text), block: text });
    }
    for (const label of ['DSA PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'X PRIVATE KEY']) {
      assert.match(reason(pem(seq(integer(1n)), label)), /block, which can't be read here/);
    }
  });

  test('legacy encrypted keys keep only Proc-Type and DEK-Info, spaced as OpenSSL takes them, written as it writes them', () => {
    const legacy = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({
      type: 'pkcs1',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: PASSPHRASE,
    }) as string;
    for (const header of ['Proc-Type:4,ENCRYPTED', 'Proc-Type:  4, ENCRYPTED', 'Proc-Type:\t4,\tENCRYPTED ']) {
      const block = read(legacy.replace('Proc-Type: 4,ENCRYPTED', header));
      assert.equal(block.block, legacy, header);
      assert.equal(block.encrypted, true);
    }
    assert.equal(createPrivateKey({ key: read(legacy).block, passphrase: PASSPHRASE }).asymmetricKeyType, 'rsa');
    const headers = `${NOT_PEM}its only header lines can be Proc-Type: 4,ENCRYPTED and DEK-Info; `;
    for (const changed of [
      legacy.replace('Proc-Type: 4,ENCRYPTED', 'Proc-Type: 4 ,ENCRYPTED'),
      legacy.replace('Proc-Type: 4,ENCRYPTED\n', 'Proc-Type: 4,ENCRYPTED\nComment: x\n'),
      legacy.replace(/DEK-Info: .*\n/, ''),
      legacy.replace(/(DEK-Info: [^,]+,)/, '$1Z'),
      legacy.replace(/(DEK-Info: .*)\n\n/, '$1\n'),
    ]) {
      assert.ok(reason(changed).startsWith(headers), changed.slice(0, 120));
    }
  });
});

describe('readKeyBlock: what consumers may do with what it returns', () => {
  test(
    'refuses an EncryptedPrivateKeyInfo under an unencrypted label, which a DER reader would decrypt uncapped',
    { timeout: 30_000 },
    () => {
      for (const label of ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY']) {
        const text = pem(derOf(COSTLY), label);
        assert.match(reason(text), /its bytes aren't (a|an) \w+, as its label/);
        for (const passphrase of [undefined, PASSPHRASE]) {
          const key = passphrase === undefined ? { pem: text } : { pem: text, passphrase };
          assert.match(refusal(() => checkKeyReference(STEP, 'key', key)).message, /as its label/);
        }
      }
    },
  );

  test('reads an unencrypted key from its DER, which is the key whatever text was around it', () => {
    const text = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const certificate = pem(seq(integer(1n)), 'CERTIFICATE');
    const checked = checkKeyReference(STEP, 'key', { pem: `\uFEFF${certificate}${text.replace(/\n/g, '\r\n')}` });
    assert.ok(!checked.encrypted);
    assert.equal(checked.pem, text);
    assert.deepEqual(checked.keyObject.export({ type: 'pkcs8', format: 'der' }), checked.der);
  });

  test(
    "takes a legacy key whose plaintext is a costly EncryptedPrivateKeyInfo, which node:crypto refuses before deriving; so OpenSSL must never get an encrypted key's block",
    { timeout: 30_000 },
    () => {
      // OpenSSL's traditional encryption: AES-256-CBC with a key from EVP_BytesToKey (MD5, one round)
      const iv = randomBytes(16);
      const salt = iv.subarray(0, 8);
      const first = createHash('md5').update(PASSPHRASE).update(salt).digest();
      const second = createHash('md5').update(first).update(PASSPHRASE).update(salt).digest();
      const encrypt = createCipheriv('aes-256-cbc', Buffer.concat([first, second]), iv);
      const ciphertext = Buffer.concat([encrypt.update(derOf(COSTLY)), encrypt.final()]);
      const base64 = (ciphertext.toString('base64').match(/.{1,64}/g) ?? []).join('\n');
      const dekInfo = `AES-256-CBC,${iv.toString('hex').toUpperCase()}`;
      const text = `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: ${dekInfo}\n\n${base64}\n-----END RSA PRIVATE KEY-----\n`;
      // the check can't see inside the ciphertext
      const checked = checkKeyReference(STEP, 'key', { pem: text, passphrase: PASSPHRASE });
      assert.ok(checked.encrypted);
      // node:crypto decrypts the outer layer and refuses what it holds before any KDF runs; a KDF would time this out
      assert.throws(() => createPrivateKey({ key: checked.block, format: 'pem', passphrase: checked.passphrase }));
    },
  );

  test('never quotes key material: a key on one line is refused with a fixed text', () => {
    for (const key of [
      generateKeyPairSync('ed25519').privateKey,
      generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey,
    ]) {
      const text = key.export({ type: 'pkcs8', format: 'pem' }) as string;
      const body = text.split('\n').slice(1, -2).join('');
      for (const oneLine of [
        text.trimEnd().replace(/\n/g, '\\n'),
        text.trimEnd().replace(/\n/g, ' '),
        text.replace(/\n/g, '\r'),
      ]) {
        const message = reason(oneLine);
        for (let at = 0; at + 8 <= body.length; at++) {
          assert.ok(!message.includes(body.slice(at, at + 8)), message);
        }
      }
    }
  });
});

describe('readKeyBlock: armour the way OpenSSL writes it, or nothing', () => {
  // each holds the costly key, so a reader that took it would run for minutes: these are refused before anything
  // could decrypt them, or the test times out
  const options = { timeout: 30_000 };

  test('a header line, read by OpenSSL and skipped by a base64 decoder', options, () => {
    for (const text of [
      wrapped(`.:${CHEAP_BASE64}`, ...COSTLY_BODY),
      wrapped(`M:B\0${CHEAP_BASE64.slice(2)}`, '', ...COSTLY_BODY),
      wrapped('Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF', '', ...COSTLY_BODY),
    ]) {
      assert.ok(reason(text).startsWith(`${NOT_PEM}a PKCS#8 key has no header lines; re-export it`));
    }
  });

  test('padding, NUL or other bytes inside the base64, where a decoder stops or skips', options, () => {
    assert.match(reason(wrapped(CHEAP_BASE64, ...COSTLY_BODY)), /padding before its end/);
    assert.match(
      reason(wrapped(`${COSTLY_BODY[0] ?? ''}\0`, ...COSTLY_BODY.slice(1))),
      /a character that isn't base64/,
    );
    assert.match(reason(wrapped(...COSTLY_BODY, '')), /a blank line/);
    assert.match(reason(wrapped(COSTLY_BODY.join(''))), /a line longer than 76 characters/);
  });

  test('control bytes or spaces after the dashes of BEGIN or END, which OpenSSL drops', options, () => {
    const lines = (suffix: string) => [
      COSTLY.replace('KEY-----\n', `KEY-----${suffix}\n`),
      COSTLY.replace(/KEY-----\n$/, `KEY-----${suffix}\n`),
    ];
    for (const suffix of ['\x01', '\0', '\x1f', ' \x0b']) {
      for (const text of lines(suffix)) {
        assert.match(reason(text), /its BEGIN or END line has more than the label between the dashes/);
      }
    }
    // spaces, tabs and a CR, as pasted keys have them, are dropped like a base64 line's
    for (const suffix of [' ', '\t', ' \t ', '\r', ' \r']) {
      for (const text of lines(suffix)) assert.match(reason(text), /asks for 2,147,483,647 iterations/);
    }
    // a second block, hidden from a reader that doesn't drop those bytes, counts as a second key
    const legacyWrapper = [
      '-----BEGIN X PRIVATE KEY-----',
      'Proc-Type: 4,ENCRYPTED',
      'DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF',
      '',
      'AAAAAAAAAAAAAAAAAAAAAA==',
      '-----END X PRIVATE KEY-----\x01',
      '-----BEGIN ENCRYPTED PRIVATE KEY-----\x01',
      ...COSTLY_BODY,
      '-----END ENCRYPTED PRIVATE KEY-----\x01',
      '-----END X PRIVATE KEY-----',
    ].join('\n');
    assert.equal(reason(legacyWrapper), 'key.pem holds 2 private keys; give exactly one');
  });

  test('a BEGIN line where OpenSSL splits a long line', options, () => {
    assert.equal(
      reason(`${'A'.repeat(254)}${COSTLY}`),
      'key.pem has a BEGIN line inside a line longer than 254 bytes; put each PEM block on lines of its own',
    );
    // counted in bytes, as OpenSSL reads them: 130 two-byte characters are 260 bytes
    assert.match(reason(`${'\u00e9'.repeat(130)}${COSTLY}`), /longer than 254 bytes/);
    // a short line that mentions one is only text
    const plain = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    assert.equal(read(`# replaces -----BEGIN ENCRYPTED PRIVATE KEY-----\n${plain}`).encrypted, false);
  });

  test(
    'bytes that are not one whole DER value: trailing bytes, indefinite length, high tags, cut short',
    options,
    () => {
      const der = derOf(COSTLY);
      const notDer = /its bytes aren't one whole DER value/;
      assert.match(reason(pem(Buffer.concat([der, Buffer.from([0])]))), notDer);
      const indefinite = Buffer.concat([Buffer.from([0x30, 0x80]), der.subarray(4), Buffer.from([0, 0])]);
      assert.match(reason(pem(indefinite)), notDer);
      assert.match(reason(pem(Buffer.from([0x1f, 0x81, 0x00, 0x00]))), notDer);
      assert.match(reason(pem(der.subarray(0, der.length - 10))), notDer);
      assert.match(reason(pem(Buffer.from('not an encrypted key'))), notDer);
      // a high tag and an indefinite length, each refused by its own check alone
      assert.match(reason(pem(Buffer.from([0x1f, 0x00]))), notDer);
      assert.match(reason(pem(Buffer.from([0x30, 0x80]))), notDer);
    },
  );

  test('refuses the costly key itself before anything decrypts it', options, () => {
    assert.match(reason(COSTLY), /asks for 2,147,483,647 iterations, more than the 2,000,000/);
    // checkKeyReference reads the parameters before the passphrase, and never decrypts
    assert.match(
      refusal(() => checkKeyReference(STEP, 'ca.key', { pem: COSTLY, passphrase: '' })).message,
      /^read public key: ca\.key\.pem's encryption asks for 2,147,483,647 iterations/,
    );
  });

  test('anything but text with a private key BEGIN line', () => {
    for (const text of [undefined, 5, {}, ['-----BEGIN'], 'no key', '-----BEGIN CERTIFICATE-----\n']) {
      assert.equal(reason(text), 'key.pem must be a private key in PEM form');
    }
    assert.equal(
      reason('-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n'),
      'key.pem has no END line for its private key; give the whole key',
    );
  });
});

describe('readKeyBlock: what decrypting costs', () => {
  test("takes OpenSSL's defaults, OWASP's 600,000 and keys at every limit, which then decrypt", () => {
    read(pbkdf2Key(2048n));
    read(pbkdf2Key(600_000n));
    read(saltIterationsKey(PKCS12_3DES, 2048n));
    read(scryptKey(16384n, 8n, 1n));
    for (const key of [
      pbkdf2Key(MAX_KEY_ITERATIONS, { real: true }),
      // SHA-1, the default, takes two outputs for an AES-256 key, which the iteration cap bounds
      pbkdf2Key(MAX_KEY_ITERATIONS, { prf: null, real: true }),
      // a SHA-512 iteration counts as four
      pbkdf2Key(MAX_KEY_WORK / 4n, { prf: 'sha512', real: true }),
      scryptKey(16384n, 8n, 2n, true),
    ]) {
      const block = read(key);
      // the hand-made keys are real ones: node:crypto opens what was checked
      const keyObject = createPrivateKey({ key: block.der, format: 'der', type: 'pkcs8', passphrase: PASSPHRASE });
      assert.equal(keyObject.asymmetricKeyType, 'ed25519');
    }
  });

  test('refuses one iteration over the limit, PBKDF2 and PKCS#12 alike', () => {
    for (const key of [pbkdf2Key(MAX_KEY_ITERATIONS + 1n), saltIterationsKey(PKCS12_3DES, MAX_KEY_ITERATIONS + 1n)]) {
      assert.match(reason(key), /asks for 2,000,001 iterations, more than the 2,000,000/);
    }
  });

  test('counts the work of each hash output, and of slower hashes', () => {
    read(pbkdf2Key(MAX_KEY_WORK / 4n, { prf: 'sha384' }));
    read(saltIterationsKey(PKCS12_3DES, MAX_KEY_WORK / 3n));
    for (const [key, work] of [
      [pbkdf2Key(MAX_KEY_WORK / 4n + 1n, { prf: 'sha512' }), '4,000,004'],
      [pbkdf2Key(MAX_KEY_WORK / 4n + 1n, { prf: 'sha384' }), '4,000,004'],
      [saltIterationsKey(PKCS12_3DES, MAX_KEY_WORK / 3n + 1n), '4,000,002'],
    ] as const) {
      assert.match(reason(key), new RegExp(`as much work as ${work} of HMAC-SHA256 and more than the 4,000,000`));
    }
    // AES-128's 16 bytes take one SHA-1 output
    read(pbkdf2Key(MAX_KEY_ITERATIONS, { prf: 'sha1', cipher: AES128_CBC }));
  });

  test("refuses a keyLength that isn't the cipher's key size, as OpenSSL does", () => {
    read(pbkdf2Key(2048n, { keyLength: 32n }));
    read(pbkdf2Key(2048n, { keyLength: 16n, cipher: AES128_CBC }));
    assert.match(
      reason(pbkdf2Key(2048n, { keyLength: 67_108_864n })),
      /a 67,108,864-byte key, and its cipher takes 32/,
    );
    assert.match(reason(pbkdf2Key(2048n, { keyLength: 16n })), /a 16-byte key, and its cipher takes 32/);
  });

  test('takes only the ciphers OpenSSL writes and node:crypto opens, naming any other', () => {
    const key = generateKeyPairSync('ed25519').privateKey;
    for (const cipher of [
      'aes-128-cbc',
      'aes-192-cbc',
      'aes-256-cbc',
      'des-ede3-cbc',
      'camellia-256-cbc',
      'aria-256-cbc',
      'sm4-cbc',
    ]) {
      const text = key.export({ type: 'pkcs8', format: 'pem', cipher, passphrase: PASSPHRASE }) as string;
      const block = read(text);
      assert.equal(
        createPrivateKey({ key: block.der, format: 'der', type: 'pkcs8', passphrase: PASSPHRASE }).asymmetricKeyType,
        'ed25519',
        cipher,
      );
    }
    // AES-256-XTS takes a 64-byte key, twice what the work cap counts with
    for (const cipher of ['1.3.111.2.1619.0.1.2', '2.16.840.1.101.3.4.1.46', '1.2.3.4']) {
      const escaped = cipher.replace(/\./g, '\\.');
      assert.match(reason(pbkdf2Key(2048n, { cipher })), new RegExp(`a scheme that can't be read \\(${escaped}\\)`));
    }
  });

  test('refuses scrypt work over N × r × p = 262,144, however it is split, and parameters OpenSSL refuses', () => {
    read(scryptKey(2n, 1n, MAX_SCRYPT_WORK / 2n));
    for (const [n, r, p] of [
      [2n ** 17n, 1n, 2n ** 17n],
      [16384n, 8n, 3n],
      [2n ** 18n, 1n, 2n],
    ] as const) {
      assert.match(reason(scryptKey(n, r, p)), /scrypt encryption asks for N × r × p = [\d,]+, more than the 262,144/);
    }
    for (const [n, r, p] of [
      [16384n, 0n, 1n],
      [16384n, 8n, 0n],
      [3n, 8n, 1n],
      [1n, 8n, 1n],
      [0n, 8n, 1n],
    ] as const) {
      assert.match(reason(scryptKey(n, r, p)), /N must be a power of two above 1 and r and p at least 1/);
    }
  });

  test('refuses every scheme OpenSSL 3 reads only with its legacy provider, and unknown ones, naming each', () => {
    const legacy = [
      ...['1', '3', '4', '6', '10', '11'].map((arc) => `1.2.840.113549.1.5.${arc}`),
      ...['1', '2', '5', '6'].map((arc) => `1.2.840.113549.1.12.1.${arc}`),
    ];
    for (const scheme of [...legacy, '1.2.3.4', '1.2.840.113549.1.5.14']) {
      const escaped = scheme.replace(/\./g, '\\.');
      assert.match(
        reason(saltIterationsKey(scheme, 2048n)),
        new RegExp(`a scheme that can't be read \\(${escaped}\\)`),
      );
    }
    read(saltIterationsKey('1.2.840.113549.1.12.1.4', 2048n));
    // an unknown KDF and an unknown PRF are named, whatever their parameters
    assert.match(reason(pbes2Key(seq(oid('1.2.3.5'), NULL))), /\(1\.2\.3\.5\)/);
    assert.match(reason(pbes2Key(seq(oid('1.2.3.5')))), /\(1\.2\.3\.5\)/);
    for (const prf of ['2.16.840.1.101.3.4.2.13', '1.2.840.113549.2.12', '1.2.840.113549.2.13']) {
      const kdf = seq(oid(PBKDF2), seq(octets(randomBytes(16)), integer(2048n), seq(oid(prf), NULL)));
      assert.match(reason(pbes2Key(kdf)), new RegExp(`\\(${prf.replace(/\./g, '\\.')}\\)`));
    }
  });

  test('refuses parameters that cannot be read: negative, oversized, extra, or not what they should be', () => {
    const unreadable = /encryption parameters can't be read; give the whole key/;
    const salt = octets(randomBytes(16));
    const negative = seq(oid(PBKDF2), seq(salt, tlv(0x02, Buffer.from([0x80, 0, 0, 0]))));
    const extra = seq(oid(PBKDF2), seq(salt, integer(1n), integer(16n), seq(oid('1.2.840.113549.2.9')), NULL));
    const noIterations = seq(oid(PBKDF2), seq(salt));
    for (const kdf of [negative, extra, noIterations]) {
      assert.match(reason(pbes2Key(kdf)), unreadable);
    }
    assert.match(reason(pbkdf2Key(2n ** 80n)), unreadable);
    // a count padded to ten bytes, longer than any count is written
    const padded = seq(oid(PBKDF2), seq(salt, tlv(0x02, Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))));
    assert.match(reason(pbes2Key(padded)), unreadable);
    const pkcs12 = seq(oid(PKCS12_3DES), seq(octets(randomBytes(8)), integer(1n)));
    // encryptedData that isn't an OCTET STRING, a third element, and no encryptedData
    for (const der of [seq(pkcs12, integer(1n)), seq(pkcs12, octets(randomBytes(8)), NULL), seq(pkcs12)]) {
      assert.match(reason(pem(der)), unreadable);
    }
  });

  test('refuses an element whose length runs past the one around it', () => {
    const algorithm = seq(oid(PKCS12_3DES), seq(octets(randomBytes(8)), integer(1n)));
    const data = randomBytes(8);
    // encryptedData says nine bytes and has eight, though the whole EncryptedPrivateKeyInfo is one DER value
    const info = tlv(0x30, algorithm, Buffer.from([0x04, 9]), data);
    assert.match(reason(pem(info)), /encryption parameters can't be read/);
  });

  test('reads each SEQUENCE with exactly the elements it can have', () => {
    const unreadable = /encryption parameters can't be read/;
    const salt = octets(randomBytes(8));
    const pkcs12 = (...params: Buffer[]) => pem(seq(seq(oid(PKCS12_3DES), seq(...params)), octets(randomBytes(8))));
    read(pkcs12(salt, integer(2048n)));
    assert.match(reason(pkcs12(salt, integer(2048n), NULL)), unreadable);
    assert.match(reason(pkcs12(integer(1n), integer(2048n))), unreadable);
    const scrypt = (...params: Buffer[]) => pbes2Key(seq(oid(SCRYPT), seq(octets(randomBytes(16)), ...params)));
    read(scrypt(integer(16384n), integer(8n), integer(1n), integer(16n)));
    assert.match(
      reason(scrypt(integer(16384n), integer(8n), integer(1n), integer(32n))),
      /a 32-byte key, and its cipher takes 16/,
    );
    assert.match(reason(scrypt(integer(16384n), integer(8n), integer(1n), integer(16n), NULL)), unreadable);
    const prf = (...identifier: Buffer[]) =>
      pbes2Key(seq(oid(PBKDF2), seq(octets(randomBytes(16)), integer(2048n), seq(...identifier))));
    read(prf(oid(HMAC.sha256)));
    read(prf(oid(HMAC.sha256), NULL));
    assert.match(reason(prf(oid(HMAC.sha256), NULL, NULL)), unreadable);
    assert.match(reason(prf(oid(HMAC.sha256), integer(1n))), unreadable);
  });

  test('keeps a bounded number of elements, whatever a SEQUENCE holds', () => {
    // run with a 64 MiB heap: keeping each of 4,000,000 elements would take hundreds of MiB and fail the run, and the
    // text is refused for its size before it is decoded
    const script = `
      import { readKeyBlock } from ${JSON.stringify(new URL('./key-encryption.ts', import.meta.url).href)};
      import { NULL, PKCS12_3DES, integer, octets, oid, pem, seq } from ${JSON.stringify(new URL('./test-der.ts', import.meta.url).href)};
      const many = Buffer.concat(Array.from({ length: 4_000_000 }, () => NULL));
      const params = seq(octets(Buffer.alloc(8)), integer(1n), many);
      try { readKeyBlock('s', 'key.pem', pem(seq(seq(oid(PKCS12_3DES), params), octets(Buffer.alloc(8))))); }
      catch (error) { console.log(error.reason); }
    `;
    const run = spawnSync(process.execPath, ['--max-old-space-size=64', '--input-type=module', '-e', script], {
      encoding: 'utf8',
    });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /longer than the 65,536 bytes/);
    // as many as fit under the size cap are walked no further than the most the SEQUENCE can hold
    const many = Buffer.concat(Array.from({ length: 20_000 }, () => NULL));
    const params = seq(octets(Buffer.alloc(8)), integer(1n), many);
    assert.match(
      reason(pem(seq(seq(oid(PKCS12_3DES), params), octets(Buffer.alloc(8))))),
      /encryption parameters can't be read/,
    );
  });
});

/** A key OpenSSL 3.5 wrote (fixtures/keys), as text */
function fixture(name: string): string {
  return readFileSync(new URL(`../fixtures/keys/${name}.pem`, import.meta.url), 'utf8');
}

/** An unsigned INTEGER of exactly `bits` bits */
function bigInteger(bits: number): Buffer {
  const bytes = randomBytes(Math.ceil(bits / 8));
  bytes[0] = ((bytes[0] ?? 0) | 0x80) >> (bytes.length * 8 - bits);
  return integer(BigInt(`0x${bytes.toString('hex')}`));
}

describe('readKeyBlock: only keys that sign, read from strict DER', () => {
  const SUPPORTED = 'give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key';
  const privateKey = (algorithm: Buffer, key = octets(integer(1n)), ...rest: Buffer[]) =>
    pem(seq(integer(0n), algorithm, key, ...rest), 'PRIVATE KEY');

  test('refuses the DH, X9.42 DH and DSA keys OpenSSL writes, with parameters, attributes and a public key', () => {
    for (const [name, label, identifier] of [
      ['dh', 'DH', '1.2.840.113549.1.3.1'],
      ['dhx', 'X9.42 DH', '1.2.840.10046.2.1'],
      ['dsa', 'DSA', '1.2.840.10040.4.1'],
    ] as const) {
      const text = fixture(name);
      // node:crypto reads each, so only the check stands between it and the uncounted reading
      assert.equal(createPrivateKey(text).asymmetricKeyType, { dh: 'dh', dhx: undefined, dsa: 'dsa' }[name]);
      const refused = `key.pem holds a ${label} key (${identifier}), which can't be used here; ${SUPPORTED}`;
      assert.equal(reason(text), refused);
      const [, algorithm = NULL, key = NULL] = elements(derOf(text));
      // OneAsymmetricKey (RFC 5958) with attributes, and version 1 with a public key
      assert.equal(reason(pem(seq(integer(0n), algorithm, key, tlv(0xa0)), 'PRIVATE KEY')), refused);
      assert.equal(
        reason(pem(seq(integer(1n), algorithm, key, tlv(0xa0), tlv(0x81, Buffer.from([1]))), 'PRIVATE KEY')),
        refused,
      );
    }
  });

  test("refuses every DSA identifier OpenSSL takes as DSA, and any algorithm that doesn't sign here, naming it", () => {
    const [, algorithm = NULL, key = NULL] = elements(derOf(fixture('dsa')));
    const [, parameters = NULL] = elements(algorithm);
    const withIdentifier = (identifier: string) =>
      pem(seq(integer(0n), seq(oid(identifier), parameters), key), 'PRIVATE KEY');
    // the old DSA identifier OpenSSL 3.5 reads as DSA
    assert.equal(createPrivateKey(withIdentifier('1.3.14.3.2.12')).asymmetricKeyType, 'dsa');
    assert.equal(
      reason(withIdentifier('1.3.14.3.2.12')),
      `key.pem holds a DSA key (1.3.14.3.2.12), which can't be used here; ${SUPPORTED}`,
    );
    // its other DSA aliases, which it refuses in a private key, are refused here too
    for (const alias of ['1.3.14.3.2.13', '1.3.14.3.2.27', '1.2.840.10040.4.3']) {
      assert.throws(() => createPrivateKey(withIdentifier(alias)), { code: 'ERR_OSSL_UNSUPPORTED' });
      assert.equal(
        reason(withIdentifier(alias)),
        `key.pem holds a key of algorithm ${alias}, which can't be used here; ${SUPPORTED}`,
      );
    }
    const x25519 = generateKeyPairSync('x25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
    assert.equal(reason(x25519), `key.pem holds a X25519 key (1.3.101.110), which can't be used here; ${SUPPORTED}`);
    assert.equal(
      reason(privateKey(seq(oid('1.2.3.4')))),
      `key.pem holds a key of algorithm 1.2.3.4, which can't be used here; ${SUPPORTED}`,
    );
  });

  test('takes the keys that sign: RSA, RSA-PSS, EC, Ed25519, Ed448 and ML-DSA', () => {
    for (const [type, options] of [
      ['rsa', { modulusLength: 2048 }],
      ['rsa-pss', { modulusLength: 2048 }],
      ['ec', { namedCurve: 'P-384' }],
      ['ed25519', {}],
      ['ed448', {}],
      ['ml-dsa-44', {}],
      ['ml-dsa-87', {}],
    ] as const) {
      const key = generateKeyPairSync(type as 'rsa', options as { modulusLength: number }).privateKey;
      assert.equal(read(key.export({ type: 'pkcs8', format: 'pem' })).type, 'pkcs8', type);
    }
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    assert.equal(read(rsa.export({ type: 'pkcs1', format: 'pem' })).type, 'pkcs1');
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    assert.equal(read(ec.export({ type: 'sec1', format: 'pem' })).type, 'sec1');
  });

  test("reads the algorithm only from DER: a form another reader takes differently isn't a PrivateKeyInfo", () => {
    const notInfo = `${NOT_PEM}its bytes aren't a PrivateKeyInfo, as its label PRIVATE KEY says; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase`;
    const dh = oid('1.2.840.113549.1.3.1');
    const parameters = seq(bigInteger(2048), integer(2n));
    const highTag = (der: Buffer, ...identifier: number[]) => Buffer.concat([Buffer.from(identifier), der.subarray(1)]);
    const longForm = (der: Buffer) => Buffer.concat([der.subarray(0, 1), Buffer.from([0x81]), der.subarray(1)]);
    const indefinite = (der: Buffer) =>
      Buffer.concat([Buffer.from([der[0] ?? 0, 0x80]), der.subarray(2), Buffer.from([0, 0])]);
    for (const algorithm of [
      seq(highTag(dh, 0x1f, 0x06), parameters),
      seq(highTag(dh, 0x1f, 0x80, 0x06), parameters),
      seq(longForm(dh), parameters),
      seq(dh, highTag(parameters, 0x3f, 0x10)),
      seq(dh, indefinite(parameters)),
      seq(dh, parameters, NULL),
      longForm(seq(dh, parameters)),
      seq(),
      seq(integer(1n)),
    ]) {
      assert.equal(reason(privateKey(algorithm)), notInfo, algorithm.toString('hex').slice(0, 40));
    }
    // a length with a leading zero octet, or in long form where the short one fits, anywhere in the structure
    assert.equal(
      reason(pem(Buffer.from('30820005020100300004000000', 'hex').subarray(0, 9), 'PRIVATE KEY')),
      `${NOT_PEM}its bytes aren't one whole DER value; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase`,
    );
    const rsa = seq(oid('1.2.840.113549.1.1.1'), Buffer.from('058100', 'hex'));
    assert.equal(reason(privateKey(rsa)), notInfo);
    // a length of 128 bytes or more with a leading zero octet
    const padded = Buffer.concat([Buffer.from('048200c8', 'hex'), Buffer.alloc(200, 1)]);
    assert.equal(reason(privateKey(seq(oid('1.3.101.112')), padded)), notInfo);
    assert.equal(read(privateKey(seq(oid('1.3.101.112')), octets(Buffer.alloc(200, 1)))).type, 'pkcs8');
    // called alone, the elements' tags are checked too: a private key that isn't an OCTET STRING
    assert.throws(
      () => {
        checkKeyDer(STEP, 'key.pem', 'pkcs8', seq(integer(0n), seq(oid('1.3.101.112')), integer(1n)));
      },
      (error: unknown) => error instanceof Refusal && error.reason === notInfo,
    );
  });

  test('refuses a multi-prime RSA key, and one over MAX_RSA_BITS, alone or in a PrivateKeyInfo', () => {
    const multiPrime = fixture('rsa-3-primes');
    assert.equal(createPrivateKey(multiPrime).asymmetricKeyType, 'rsa');
    const refusedPrimes =
      "key.pem holds a multi-prime RSA key, which can't be used here; give an RSA key with two primes, as OpenSSL makes by default";
    assert.equal(reason(multiPrime), refusedPrimes);
    const [, , key = NULL] = elements(derOf(multiPrime));
    const inner = key.subarray(4);
    assert.equal(reason(pem(inner, 'RSA PRIVATE KEY')), refusedPrimes);
    const numbers = (version: bigint, modulus: Buffer) =>
      seq(integer(version), modulus, ...Array.from({ length: 7 }, () => integer(3n)));
    // version 1 is multi-prime even without otherPrimeInfos, and otherPrimeInfos are more primes whatever the version
    assert.equal(reason(pem(numbers(1n, bigInteger(2048)), 'RSA PRIVATE KEY')), refusedPrimes);
    const withOthers = Buffer.concat([numbers(0n, bigInteger(2048)).subarray(4), seq(seq(integer(3n)))]);
    assert.equal(reason(pem(tlv(0x30, withOthers), 'RSA PRIVATE KEY')), refusedPrimes);
    const refusedSize =
      'key.pem holds a 16,385-bit RSA key, more than the 16,384 bits that can be used here; give an RSA key of 16,384 bits or fewer';
    assert.equal(reason(pem(numbers(0n, bigInteger(MAX_RSA_BITS + 1)), 'RSA PRIVATE KEY')), refusedSize);
    for (const algorithm of ['1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10']) {
      const wrapped = (der: Buffer) => privateKey(seq(oid(algorithm), NULL), octets(der));
      assert.equal(reason(wrapped(numbers(0n, bigInteger(MAX_RSA_BITS + 1)))), refusedSize);
      assert.equal(reason(wrapped(inner)), refusedPrimes);
      assert.equal(read(wrapped(numbers(0n, bigInteger(MAX_RSA_BITS)))).type, 'pkcs8');
    }
    // the largest RSA key that can be used, as OpenSSL writes it, read and well under the size cap even encrypted
    const largest = fixture('rsa-16384');
    assert.equal(read(largest).type, 'pkcs8');
    const encrypted = createPrivateKey(largest).export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'p',
    });
    assert.ok(Buffer.byteLength(encrypted) * 4 < MAX_KEY_PEM_BYTES);
    assert.equal(read(encrypted).encrypted, true);
  });

  test("refuses an EC key that gives its curve's numbers rather than its name", () => {
    const refused =
      "key.pem holds an EC key that gives its curve's numbers rather than its name, which can't be used here; give a key on P-256, P-384 or P-521";
    const explicit = seq(integer(1n), bigInteger(256));
    assert.equal(reason(privateKey(seq(oid('1.2.840.10045.2.1'), explicit))), refused);
    assert.equal(
      reason(pem(seq(integer(1n), octets(Buffer.alloc(32, 1)), tlv(0xa0, explicit)), 'EC PRIVATE KEY')),
      refused,
    );
    assert.equal(
      read(pem(seq(integer(1n), octets(Buffer.alloc(32, 1)), tlv(0xa0, oid('1.2.840.10045.3.1.7'))), 'EC PRIVATE KEY'))
        .type,
      'sec1',
    );
  });

  test('refuses an EC private key outside 1 to n - 1, or longer than its curve has, and reads one inside', () => {
    const curves = [
      ['P-256', '1.2.840.10045.3.1.7', 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n, 32],
      [
        'P-384',
        '1.3.132.0.34',
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
        48,
      ],
      [
        'P-521',
        '1.3.132.0.35',
        0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
        66,
      ],
    ] as const;
    const bytesOf = (value: bigint, length: number) => Buffer.from(value.toString(16).padStart(length * 2, '0'), 'hex');
    for (const [name, curve, n, length] of curves) {
      const sec1 = (scalar: Buffer) => pem(seq(integer(1n), octets(scalar), tlv(0xa0, oid(curve))), 'EC PRIVATE KEY');
      const algorithm = seq(oid('1.2.840.10045.2.1'), oid(curve));
      const pkcs8 = (scalar: Buffer) => privateKey(algorithm, octets(seq(integer(1n), octets(scalar))));
      // and one whose ECPrivateKey names the curve inside too, as OpenSSL writes it
      const pkcs8Named = (scalar: Buffer) =>
        privateKey(algorithm, octets(seq(integer(1n), octets(scalar), tlv(0xa0, oid(curve)))));
      // the order is the curve's own: (n - 1)G is -G, a point with G's x and another y, which no other n gives
      const point = (scalar: bigint) =>
        createPublicKey(createPrivateKey(sec1(bytesOf(scalar, length)))).export({ format: 'jwk' });
      const [g, minusG] = [point(1n), point(n - 1n)];
      assert.equal(minusG.x, g.x, name);
      assert.notEqual(minusG.y, g.y, name);
      const outside = `key.pem holds an EC private key that isn't from 1 to one less than ${name}'s order, so it isn't a key on ${name}; give a key generated on ${name}, as openssl genpkey makes one`;
      const longer = `key.pem holds an EC private key of ${length + 1} bytes, more than the ${length} a ${name} key has, so it isn't a key on ${name}; give a key generated on ${name}, as openssl genpkey makes one`;
      for (const wrap of [sec1, pkcs8, pkcs8Named]) {
        for (const scalar of [
          Buffer.alloc(0),
          bytesOf(0n, length),
          bytesOf(n, length),
          bytesOf(n + 1n, length),
          bytesOf(2n ** BigInt(length * 8) - 1n, length),
        ]) {
          assert.equal(reason(wrap(scalar)), outside, `${name} ${scalar.toString('hex')}`);
        }
        // longer than the curve once leading zeros are dropped: one byte more, and twice as long
        assert.equal(reason(wrap(Buffer.concat([Buffer.from([1]), bytesOf(0n, length)]))), longer, name);
        assert.ok(
          reason(wrap(Buffer.alloc(length * 2, 7))).startsWith(
            `key.pem holds an EC private key of ${length * 2} bytes`,
          ),
        );
        // 1 and n - 1 are keys, and so is one written shorter, without its leading zeros, or longer, with one zero
        // before it as some writers put one, or two: node:crypto opens each
        for (const scalar of [
          bytesOf(1n, length),
          bytesOf(n - 1n, length),
          bytesOf(5n, 1),
          bytesOf(n - 1n, length + 1),
          bytesOf(n - 1n, length + 2),
        ]) {
          const text = wrap(scalar);
          assert.equal(read(text).encrypted, false, name);
          assert.ok(createPrivateKey(text).asymmetricKeyDetails?.namedCurve !== undefined, name);
        }
      }
    }
  });

  test("reads an ECPrivateKey's [0] and [1] each at most once and in order, as OpenSSL does", () => {
    const p256 = tlv(0xa0, oid('1.2.840.10045.3.1.7'));
    const p384 = tlv(0xa0, oid('1.3.132.0.34'));
    const publicKey = tlv(0xa1, tlv(0x03, Buffer.from([0, 4]), Buffer.alloc(64, 1)));
    const ecKey = (...rest: Buffer[]) => pem(seq(integer(1n), octets(Buffer.alloc(32, 1)), ...rest), 'EC PRIVATE KEY');
    const refused = `${NOT_PEM}its bytes aren't an ECPrivateKey; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase`;
    // a second [0], which a reader taking the first would check against the wrong curve, or [1] before [0]
    assert.equal(reason(ecKey(p384, p256)), refused);
    assert.equal(reason(ecKey(publicKey, p256)), refused);
    assert.equal(reason(ecKey(publicKey, publicKey)), refused);
    // five elements are refused before, as no ECPrivateKey at all
    assert.match(
      reason(ecKey(p256, publicKey, publicKey)),
      /its bytes aren't an ECPrivateKey, as its label EC PRIVATE KEY says/,
    );
    assert.equal(read(ecKey(p256, publicKey)).type, 'sec1');
  });

  test('refuses an EC key whose parameters are missing or NULL as one that names no curve, not as numbers', () => {
    const unnamed = `${NOT_PEM}its EC key doesn't name its curve; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase`;
    const ecKey = (inner: Buffer[]) => seq(integer(1n), octets(Buffer.alloc(32, 1)), ...inner);
    const p256 = [tlv(0xa0, oid('1.2.840.10045.3.1.7'))];
    // no outer curve, with or without the inner one: the inner one is never taken in its place
    for (const inner of [[], p256]) {
      assert.equal(reason(privateKey(seq(oid('1.2.840.10045.2.1')), octets(ecKey(inner)))), unnamed);
      assert.equal(reason(privateKey(seq(oid('1.2.840.10045.2.1'), NULL), octets(ecKey(inner)))), unnamed);
    }
    // an ECPrivateKey alone names its curve in its parameters or nowhere: without them, with or without a public key,
    // it is refused here, not left to node:crypto
    assert.equal(reason(pem(ecKey([]), 'EC PRIVATE KEY')), unnamed);
    assert.equal(
      reason(pem(ecKey([tlv(0xa1, tlv(0x03, Buffer.from([0, 4]), Buffer.alloc(64, 1)))]), 'EC PRIVATE KEY')),
      unnamed,
    );
    // inside a PrivateKeyInfo the algorithm names it, so the ECPrivateKey may leave its parameters out
    assert.equal(
      read(privateKey(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), octets(ecKey([])))).type,
      'pkcs8',
    );
    // implicitCurve (NULL) inside, alone and inside a PrivateKeyInfo
    assert.equal(reason(pem(ecKey([tlv(0xa0, NULL)]), 'EC PRIVATE KEY')), unnamed);
    assert.equal(
      reason(privateKey(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), octets(ecKey([tlv(0xa0, NULL)])))),
      unnamed,
    );
  });

  test('refuses text over MAX_KEY_PEM_BYTES before reading it, and reads text at the cap', () => {
    const key = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const padding = (bytes: number) => `${'#'.repeat(bytes - Buffer.byteLength(key) - 1)}\n`;
    assert.equal(read(`${padding(MAX_KEY_PEM_BYTES)}${key}`).type, 'pkcs8');
    assert.equal(
      reason(`${padding(MAX_KEY_PEM_BYTES + 1)}${key}`),
      "key.pem is longer than the 65,536 bytes a private key's PEM can be; give the key alone, without other blocks around it",
    );
    // counted in bytes, not characters
    assert.match(reason(`${'é'.repeat(MAX_KEY_PEM_BYTES / 2)}${key}`), /longer than the 65,536 bytes/);
  });

  test('drops spaces, tabs and CRs at the end of base64 and header lines, and reads the same bytes', () => {
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const text = key.export({ type: 'pkcs8', format: 'pem' }) as string;
    const lines = text.split('\n');
    const pasted = lines.map((line, at) => (at > 0 && at < lines.length - 2 ? `${line} \t\r \r` : line)).join('\n');
    assert.deepEqual(read(pasted).der, read(text).der);
    const traditional = key.export({ type: 'sec1', format: 'pem', cipher: 'aes-128-cbc', passphrase: 'p' }) as string;
    const spaced = traditional
      .split('\n')
      .map((line) => (line === '' ? line : `${line}\t `))
      .join('\n');
    assert.equal(read(spaced).block, read(traditional).block);
    // a control byte that isn't one of them still makes the line not base64
    assert.match(reason(pasted.replace(' \t\r \r', '\x0b')), /a character that isn't base64/);
  });

  test('reads trailing whitespace in time that grows with its length only', () => {
    const run = (text: string) => {
      const started = performance.now();
      try {
        read(text);
      } catch {
        // refused, as it should be: only the time counts here
      }
      return performance.now() - started;
    };
    // a quadratic trim takes seconds over a run of 60,000 spaces that ends in another character
    const spaces = ' '.repeat(60_000);
    for (const text of [
      `-----BEGIN PRIVATE KEY-----\n${spaces}A\n-----END PRIVATE KEY-----\n`,
      `-----BEGIN PRIVATE KEY-----${spaces}\x01\nAAAA\n-----END PRIVATE KEY-----\n`,
      `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED${spaces}x\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n`,
      `-----BEGIN PRIVATE KEY-----\n${'\t\r'.repeat(30_000)}A\n-----END PRIVATE KEY-----\n`,
    ]) {
      assert.ok(run(text) < 250, text.slice(0, 40));
    }
  });

  test('takes EC keys on P-256, P-384 and P-521 only, and the curve the ECPrivateKey inside names', () => {
    const SUPPORTED_CURVES = 'give a key on P-256, P-384 or P-521';
    const EC = '1.2.840.10045.2.1';
    const P256 = '1.2.840.10045.3.1.7';
    const ecKey = (...parameters: Buffer[]) =>
      octets(seq(integer(1n), octets(Buffer.alloc(32, 1)), ...parameters.map((given) => tlv(0xa0, given))));
    for (const curve of ['prime256v1', 'secp384r1', 'secp521r1']) {
      const key = generateKeyPairSync('ec', { namedCurve: curve }).privateKey;
      assert.equal(read(key.export({ type: 'pkcs8', format: 'pem' })).type, 'pkcs8', curve);
      assert.equal(read(key.export({ type: 'sec1', format: 'pem' })).type, 'sec1', curve);
    }
    // the same curve inside as outside, as some writers give it, is taken
    assert.equal(read(privateKey(seq(oid(EC), oid(P256)), ecKey(oid(P256)))).type, 'pkcs8');
    for (const curve of ['secp256k1', 'brainpoolP256r1']) {
      const key = generateKeyPairSync('ec', { namedCurve: curve }).privateKey;
      const identifier = curve === 'secp256k1' ? '1.3.132.0.10' : '1.3.36.3.3.2.8.1.1.7';
      const refused = `key.pem holds an EC key on the curve ${identifier}, which can't be used here; ${SUPPORTED_CURVES}`;
      assert.equal(reason(key.export({ type: 'pkcs8', format: 'pem' })), refused);
      assert.equal(reason(key.export({ type: 'sec1', format: 'pem' })), refused);
    }
    // SM2, which node:crypto reads as a key of no type
    const sm2 = fixture('sm2');
    assert.equal(createPrivateKey(sm2).asymmetricKeyType, undefined);
    assert.match(reason(sm2), /on the curve 1\.2\.156\.10197\.1\.301, which can't be used here/);
    // OpenSSL uses the parameters inside: explicit ones, another curve, or one not allowed are refused
    const explicit = seq(integer(1n), bigInteger(256));
    assert.match(reason(privateKey(seq(oid(EC), oid(P256)), ecKey(explicit))), /gives its curve's numbers/);
    assert.equal(
      reason(privateKey(seq(oid(EC), oid(P256)), ecKey(oid('1.3.132.0.10')))),
      `${NOT_PEM}its EC key names the curve 1.3.132.0.10 inside, and its algorithm names ${P256}; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase`,
    );
    assert.match(
      reason(pem(seq(integer(1n), octets(Buffer.alloc(32, 1)), tlv(0xa0, oid('1.3.132.0.10'))), 'EC PRIVATE KEY')),
      /on the curve 1\.3\.132\.0\.10/,
    );
  });

  test('reads a PrivateKeyInfo of at most five elements, and an RSA version of one octet', () => {
    const key = derOf(generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string);
    const parts = elements(key);
    const withParts = (...extra: Buffer[]) => pem(seq(integer(1n), ...parts.slice(1), ...extra), 'PRIVATE KEY');
    assert.equal(read(withParts(tlv(0xa0), tlv(0x81, Buffer.from([0, 1])))).type, 'pkcs8');
    assert.match(reason(withParts(tlv(0xa0), tlv(0x81, Buffer.from([0, 1])), NULL)), /aren't a PrivateKeyInfo/);
    const numbers = (version: Buffer) =>
      seq(version, bigInteger(2048), ...Array.from({ length: 7 }, () => integer(3n)));
    for (const version of ['02020000', '02020001', '020102']) {
      assert.equal(
        reason(pem(numbers(Buffer.from(version, 'hex')), 'RSA PRIVATE KEY')),
        `${NOT_PEM}its RSA key's version isn't 0, as a key with two primes has; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase`,
        version,
      );
    }
  });

  test('takes SLH-DSA keys, every parameter set, and refuses one with parameters', () => {
    for (const name of ['slh-dsa-sha2-128s', 'slh-dsa-shake-128f']) {
      const text = fixture(name);
      assert.equal(read(text).type, 'pkcs8', name);
      assert.equal(createPrivateKey(text).asymmetricKeyType, name);
    }
    const sets = Object.entries(SIGNING_KEY_OIDS).filter(([name]) => name.startsWith('SLH-DSA-'));
    assert.equal(sets.length, 12);
    for (const [name, identifier] of sets) {
      // each name is tied to its identifier by a key node:crypto makes for that name
      const made = generateKeyPairSync(name.toLowerCase() as 'ed25519').privateKey.export({
        type: 'pkcs8',
        format: 'der',
      });
      const [, algorithm, key] = elements(made);
      assert.deepEqual(elements(algorithm!), [oid(identifier)], name);
      assert.equal(read(pem(made, 'PRIVATE KEY')).type, 'pkcs8', name);
      // a stand-in as long as the set's private key (4n bytes: n is 16, 24 or 32), without and with parameters
      const bytes = (Number(/-(\d+)[sf]$/.exec(name)?.[1]) / 8) * 4;
      const standIn = octets(Buffer.alloc(bytes, 1));
      assert.equal(standIn.length, key!.length, name);
      assert.equal(read(privateKey(seq(oid(identifier)), standIn)).type, 'pkcs8', name);
      for (const parameters of [NULL, oid(identifier), seq()]) {
        assert.equal(
          reason(privateKey(seq(oid(identifier), parameters), standIn)),
          `${NOT_PEM}its SLH-DSA algorithm has parameters, which it never takes; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase`,
          name,
        );
      }
    }
    // the arcs on either side are ML-DSA-87 and no key at all
    assert.match(
      reason(privateKey(seq(oid('2.16.840.1.101.3.4.3.32')))),
      /a key of algorithm 2\.16\.840\.1\.101\.3\.4\.3\.32/,
    );
  });
});
