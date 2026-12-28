import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  CONTENT_OPTIONS,
  CSR_OPTIONS,
  MAX_CHALLENGE_PASSWORD_BYTES,
  MAX_SERIAL_BYTES,
  checkChallengePassword,
  checkChallengePasswordEncoding,
  checkContent,
  checkSerialNumber,
  checkValidity,
  onePem,
  readTime,
  readVersion,
  serialText,
} from './content.ts';
import { Refusal } from './errors.ts';

const STEP = 'sign certificate';

/** Runs `run`, which must throw a Refusal for STEP whose message matches `message` */
function refuses(run: () => unknown, message: RegExp, step = STEP): Refusal {
  try {
    run();
  } catch (error) {
    assert.ok(error instanceof Refusal, String(error));
    assert.equal(error.code, 'INVALID_OPTION');
    assert.equal(error.step, step);
    assert.equal(error.message, `${step}: ${error.reason}`);
    assert.match(error.message, message);
    return error;
  }
  return assert.fail(`expected a refusal matching ${String(message)}`);
}

const VALIDITY = { notBefore: '2026-12-17T18:00:00Z', notAfter: '2027-12-17T18:00:00Z' };

describe('checkValidity', () => {
  test('returns both times as YYYYMMDDHHMMSSZ', () => {
    assert.deepEqual(checkValidity(STEP, VALIDITY), { notBefore: '20261217180000Z', notAfter: '20271217180000Z' });
    assert.deepEqual(checkValidity(STEP, { notBefore: '2049-12-31T23:59:59Z', notAfter: '2050-01-01T00:00:00Z' }), {
      notBefore: '20491231235959Z',
      notAfter: '20500101000000Z',
    });
  });

  test('takes any real time, leap days and the end of 9999 included', () => {
    assert.deepEqual(
      checkValidity(STEP, { ...VALIDITY, notAfter: '9999-12-31T23:59:59Z' }).notAfter,
      '99991231235959Z',
    );
    assert.deepEqual(
      checkValidity(STEP, { ...VALIDITY, notAfter: '2028-02-29T00:00:00Z' }).notAfter,
      '20280229000000Z',
    );
    assert.deepEqual(checkValidity(STEP, { notBefore: '1950-01-01T00:00:00Z', notAfter: '1950-01-01T00:00:01Z' }), {
      notBefore: '19500101000000Z',
      notAfter: '19500101000001Z',
    });
  });

  test('refuses other time formats and times that do not exist', () => {
    for (const notAfter of [
      '2027-12-17',
      '2027-12-17T18:00:00',
      '2027-12-17T18:00:00.000Z',
      '2027-12-17T18:00:00+01:00',
      '2027-02-30T00:00:00Z',
      '2027-02-29T00:00:00Z',
      '2027-12-17T24:00:00Z',
      '20271217180000Z',
      new Date(),
      1,
      undefined,
    ]) {
      refuses(
        () => checkValidity(STEP, { ...VALIDITY, notAfter }),
        /^sign certificate: validity\.notAfter must be a real UTC time to the second, such as 2026-12-17T18:00:00Z$/,
      );
    }
    refuses(
      () => checkValidity(STEP, { ...VALIDITY, notBefore: 'now' }),
      /validity\.notBefore must be a real UTC time/,
    );
  });

  test('refuses an end that is not after the start', () => {
    for (const notAfter of [VALIDITY.notBefore, '2026-12-17T17:59:59Z']) {
      refuses(
        () => checkValidity(STEP, { ...VALIDITY, notAfter }),
        /^sign certificate: validity\.notAfter must be later than validity\.notBefore$/,
      );
    }
  });

  test('refuses a validity that is not a plain object, or has a field of another name', () => {
    for (const validity of [undefined, null, 'x', [], new Date()]) {
      refuses(() => checkValidity(STEP, validity), /^sign certificate: validity must be a plain object$/);
    }
    refuses(() => checkValidity(STEP, { ...VALIDITY, days: 30 }), /validity has no option "days"/);
  });
});

describe('checkSerialNumber', () => {
  test('returns the serial number given in hex, without leading zero octets', () => {
    for (const [given, issued] of [
      ['01', '01'],
      ['0000a1ff', 'a1ff'],
      ['00a1ff', 'a1ff'],
      ['7F', '7F'],
      ['0a1b2c', '0a1b2c'],
      ['7f'.repeat(20), '7f'.repeat(20)],
      [`00${'7f'.repeat(20)}`, '7f'.repeat(20)],
      ['ff'.repeat(19), 'ff'.repeat(19)],
      [`00${'ff'.repeat(19)}`, 'ff'.repeat(19)],
    ] as const) {
      assert.equal(checkSerialNumber(STEP, given), issued, given);
    }
  });

  test('left out, makes 20 random bytes, positive and always 20 bytes long', () => {
    const random = Array.from({ length: 50 }, () => checkSerialNumber(STEP, undefined));
    for (const serial of random) assert.match(serial, /^[4-7][0-9a-f]{39}$/);
    assert.equal(new Set(random).size, random.length);
    assert.equal(MAX_SERIAL_BYTES, 20);
  });

  test('refuses a serial number that is zero, negative, too long or not hex', () => {
    for (const serialNumber of [
      '',
      '00',
      '0000',
      '1',
      'xy',
      '0x01',
      '-01',
      'ff'.repeat(20),
      '80'.padEnd(40, '0'),
      '01'.repeat(21),
      1,
      null,
    ]) {
      refuses(
        () => checkSerialNumber(STEP, serialNumber),
        /^sign certificate: serialNumber must be hex in whole bytes, above zero and at most 20 bytes as a positive integer, such as 0a1b2c; leave it out for a random one$/,
      );
    }
  });
});

describe('onePem', () => {
  const certificate = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
  const key = '-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n';
  const csr = '-----BEGIN CERTIFICATE REQUEST-----\nMIIC\n-----END CERTIFICATE REQUEST-----\n';
  const CERTIFICATE = /^CERTIFICATE$/;
  const CSR = /^(NEW )?CERTIFICATE REQUEST$/;
  const pemOf = (value: unknown, label = CERTIFICATE, path = 'ca.certificate', what = 'certificate') =>
    onePem(STEP, path, value, label, what);

  test('returns the one block, ending in a line break', () => {
    assert.equal(pemOf(certificate), certificate);
    assert.equal(pemOf(certificate.trimEnd()), certificate);
    assert.equal(pemOf(csr, CSR, 'csr', 'CSR'), csr);
    const old = csr.replaceAll('CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST');
    assert.equal(pemOf(old, CSR, 'csr', 'CSR'), old);
  });

  test('leaves out the text around the block', () => {
    const noted = (text: string) => `Bag Attributes\n  a: b\n${text}more text\n`;
    assert.equal(pemOf(noted(certificate)), certificate);
    assert.equal(pemOf(noted(csr), CSR, 'csr', 'CSR'), csr);
    assert.equal(
      pemOf(`Certificate:\r\n    Data: ...\r\n${certificate.replaceAll('\n', '\r\n')}`),
      `${certificate.replaceAll('\n', '\r\n').trimEnd()}\n`,
    );
  });

  test('refuses another block, a second block, a block with no end and anything but text', () => {
    for (const value of [
      key + certificate,
      certificate + key,
      certificate + certificate,
      certificate.slice(0, -10),
      csr,
      key,
      '',
      'x',
      undefined,
      1,
    ]) {
      refuses(
        () => pemOf(value),
        /^sign certificate: ca\.certificate must be one certificate in PEM form, without other PEM blocks$/,
      );
    }
    refuses(() => pemOf(csr + csr, CSR, 'csr', 'CSR'), /^sign certificate: csr must be one CSR in PEM form/);
    refuses(() => pemOf(certificate, CSR, 'csr', 'CSR'), /csr must be one CSR in PEM form/);
  });
});

describe('checkChallengePassword', () => {
  test('takes up to 16384 bytes as UTF-8, far beyond the 255 characters of PKCS#9', () => {
    checkChallengePassword(STEP, 'chal $lenge "x" \\ y');
    checkChallengePassword(STEP, 'x'.repeat(MAX_CHALLENGE_PASSWORD_BYTES));
    checkChallengePassword(STEP, '😀'.repeat(4096));
    assert.equal(MAX_CHALLENGE_PASSWORD_BYTES, 16384);
  });

  test('refuses a longer one', () => {
    for (const value of ['x'.repeat(16385), `${'😀'.repeat(4096)}x`]) {
      refuses(() => {
        checkChallengePassword(STEP, value);
      }, /^sign certificate: attributes\.challengePassword is longer than 16384 bytes as UTF-8; use a shorter one$/);
    }
  });

  test('refuses a password that is empty, not text or has control characters, without repeating it', () => {
    refuses(() => {
      checkChallengePassword(STEP, '');
    }, /attributes\.challengePassword must be a non-empty string/);
    refuses(() => {
      checkChallengePassword(STEP, 1);
    }, /attributes\.challengePassword must be a non-empty string/);
    const error = refuses(() => {
      checkChallengePassword(STEP, 'secret\npart');
    }, /attributes\.challengePassword contains a control character/);
    assert.ok(!error.message.includes('secret'));
  });
});

describe('checkChallengePasswordEncoding', () => {
  const check = (value: string | undefined, encoding: unknown) => () => {
    checkChallengePasswordEncoding(STEP, value, encoding);
  };

  test('takes each string type for text it holds, and none', () => {
    for (const [encoding, value] of [
      ['printable', "Az09 '()+,-./:=?"],
      ['ia5', 'a_b@c'],
      ['utf8', 'é😀'],
      ['universal', 'é😀'],
      ['teletex', 'é\u00ff'],
      ['bmp', 'é\uffff'],
      ['numeric', '12 34'],
      [undefined, 'é😀'],
      [undefined, undefined],
    ] as const) {
      check(value, encoding)();
    }
  });

  test('refuses text the type cannot hold, without repeating it', () => {
    for (const [encoding, value] of [
      ['printable', 'sec_ret'],
      ['ia5', 'secrét'],
      ['teletex', 'sec\u0100ret'],
      ['bmp', 'sec😀ret'],
      ['numeric', '12a'],
    ] as const) {
      const error = refuses(
        check(value, encoding),
        new RegExp(
          `^sign certificate: attributes\\.challengePassword has characters its encoding ${encoding} can't hold; use challengePasswordEncoding utf8, or leave it out$`,
        ),
      );
      assert.ok(!error.message.includes(value));
    }
  });

  test('refuses an unknown type, and one without a password', () => {
    for (const encoding of ['visible', '', 1, null, 'toString']) {
      refuses(
        check('x', encoding),
        /attributes\.challengePasswordEncoding must be utf8, printable, ia5, teletex, bmp, universal, numeric, or left out$/,
      );
    }
    refuses(
      check(undefined, 'utf8'),
      /attributes\.challengePasswordEncoding applies to challengePassword; leave it out without one$/,
    );
  });
});

describe('checkContent', () => {
  const subject = [[{ type: 'commonName', value: 'host01' }], [{ type: 'countryName', value: 'US' }]];

  test('returns the subject in the order it is issued, and the defaults for what is left out', () => {
    assert.deepEqual(checkContent(STEP, { subject }, 'certificate'), {
      subject: [subject[1], subject[0]],
      extensions: [],
      ordering: 'recommended',
      stringEncoding: 'default',
    });
  });

  test('keeps the subject as given when asked, and takes the choices given', () => {
    const extensions = [{ name: 'subjectKeyIdentifier' }];
    const content = checkContent(
      STEP,
      { subject, extensions, ordering: 'asGiven', stringEncoding: 'printableWherePossible' },
      'certificate',
    );
    assert.deepEqual(content, { subject, extensions, ordering: 'asGiven', stringEncoding: 'printableWherePossible' });
    assert.deepEqual(checkContent(STEP, { subject: [] }, 'request').subject, []);
  });

  test('refuses a subject, extensions or choices that are not right, naming the option', () => {
    refuses(() => checkContent(STEP, {}, 'certificate'), /^sign certificate: subject must be a list of RDNs/);
    refuses(
      () => checkContent(STEP, { subject: [[{ type: 'commonName', value: '' }]] }, 'certificate'),
      /subject\[0\]\[0\]\.value must be a non-empty string/,
    );
    refuses(() => checkContent(STEP, { subject, extensions: null }, 'certificate'), /extensions must be a list/);
    refuses(
      () => checkContent(STEP, { subject, ordering: 'sorted' }, 'certificate'),
      /^sign certificate: ordering must be recommended or asGiven$/,
    );
    refuses(
      () => checkContent(STEP, { subject, stringEncoding: 'utf8' }, 'certificate'),
      /^sign certificate: stringEncoding must be default or printableWherePossible$/,
    );
  });

  test('checks the extensions for where they go', () => {
    const extensions = [{ name: 'authorityKeyIdentifier' }];
    checkContent(STEP, { subject, extensions: [{ name: 'subjectKeyIdentifier' }, ...extensions] }, 'certificate');
    refuses(
      () => checkContent('create CSR', { subject, extensions }, 'request'),
      /leave it out of the CSR/,
      'create CSR',
    );
  });
});

describe('option lists', () => {
  test('list the fields of CertificateContent and CreateCsrOptions', () => {
    assert.deepEqual(CONTENT_OPTIONS, [
      'subject',
      'validity',
      'extensions',
      'serialNumber',
      'ordering',
      'stringEncoding',
      'signature',
      'signal',
    ]);
    assert.deepEqual(CSR_OPTIONS, [
      'key',
      'subject',
      'extensions',
      'attributes',
      'ordering',
      'stringEncoding',
      'signature',
      'signal',
    ]);
  });
});

describe('serialText', () => {
  test('writes the serial number as OpenSSL 3.5.5 prints it, in lowercase hex', () => {
    // openssl x509 -text: 0 (0x0), 255 (0xff), -1 (-0x1), -129 (-0x81)
    const cases: [string, string][] = [
      ['00', '00'],
      ['01', '01'],
      ['00ff', 'ff'],
      ['7f', '7f'],
      ['0A1B', '0a1b'],
      ['ff', '-01'],
      ['80', '-80'],
      ['ff7f', '-81'],
      ['ff00', '-0100'],
      ['8000', '-8000'],
    ];
    for (const [content, text] of cases) assert.equal(serialText(content), text, content);
    // a positive one is what checkSerialNumber takes back
    assert.equal(checkSerialNumber('sign certificate', serialText('00ff')), 'ff');
  });

  test('refuses what OpenSSL refuses as it decodes: a needless leading octet, no content, not hex', () => {
    // openssl x509 3.5.5 refuses a certificate with serial content 0001
    for (const content of ['0001', '007f', 'ff80', 'ffff', '', '0', 'zz']) {
      assert.throws(() => serialText(content), RangeError, content);
    }
  });
});

describe('readTime', () => {
  const hex = (text: string) => Buffer.from(text, 'latin1').toString('hex');
  const utc = (text: string) => readTime(0x17, hex(text));
  const generalized = (text: string) => readTime(0x18, hex(text));

  test('reads the times OpenSSL 3.5.5 reads, as it prints them', () => {
    // each checked with openssl x509 -text on a certificate holding it (2026-12-24)
    assert.deepEqual(utc('260101000000Z'), { time: '2026-01-01T00:00:00Z', canonical: true });
    assert.deepEqual(utc('491231235959Z'), { time: '2049-12-31T23:59:59Z', canonical: true });
    assert.deepEqual(utc('500101000000Z'), { time: '1950-01-01T00:00:00Z', canonical: true });
    assert.deepEqual(utc('2601010000+0100'), { time: '2025-12-31T23:00:00Z', canonical: false });
    assert.deepEqual(utc('260101000000-0130'), { time: '2026-01-01T01:30:00Z', canonical: false });
    assert.deepEqual(generalized('20500101000000Z'), { time: '2050-01-01T00:00:00Z', canonical: true });
    assert.deepEqual(generalized('19491231235959Z'), { time: '1949-12-31T23:59:59Z', canonical: true });
    assert.deepEqual(generalized('99991231235959Z'), { time: '9999-12-31T23:59:59Z', canonical: true });
    assert.deepEqual(generalized('00000101000000Z'), { time: '0000-01-01T00:00:00Z', canonical: true });
    // the 2050 rule broken, an offset, a fraction (dropped)
    assert.deepEqual(generalized('20260101000000Z'), { time: '2026-01-01T00:00:00Z', canonical: false });
    assert.deepEqual(generalized('20260101000000+0100'), { time: '2025-12-31T23:00:00Z', canonical: false });
    assert.deepEqual(generalized('20260101000000.5Z'), { time: '2026-01-01T00:00:00Z', canonical: false });
    assert.deepEqual(generalized('20260101000000.50Z'), { time: '2026-01-01T00:00:00Z', canonical: false });
    assert.deepEqual(utc('240229120000Z'), { time: '2024-02-29T12:00:00Z', canonical: true });
  });

  test('throws only where OpenSSL refuses the certificate as it decodes', () => {
    for (const text of ['2601010000Z', '26010100000Z', '260101000000', '']) {
      assert.throws(() => utc(text), RangeError, text);
    }
    for (const text of ['202601010000Z', '20260101000000', '2026010100000Z']) {
      assert.throws(() => generalized(text), RangeError, text);
    }
    // another tag, content that isn't hex
    assert.throws(() => readTime(0x04, hex('260101000000Z')), RangeError);
    assert.throws(() => readTime(0x17, '3'), RangeError);
  });

  test('gives no moment where OpenSSL prints Bad time value, and still reads the certificate', () => {
    // each run with openssl x509 3.5.5 (2026-12-24): the certificate is read, its time printed as Bad time value
    const bad = { canonical: false };
    for (const text of [
      'XXXXXXXXXXXXZ',
      '260101000000z',
      '260101000000Z ',
      '261301000000Z',
      '260230000000Z',
      '250229000000Z',
      '260101240000Z',
      '260101000060Z',
      '260101006000Z',
      '260101000000+1300',
      '260101000000+0160',
      '260101000000.5Z',
    ]) {
      assert.deepEqual(utc(text), bad, text);
    }
    for (const text of [
      '20260101000000.5',
      '20260101000000.Z',
      '20260101000000,5Z',
      '19000229000000Z',
      // an offset that moves the time outside the years 1900 to 9999
      '19000101000000+0100',
      '15000101000000+0001',
      '00000101000000-0100',
      '99991231235959-0100',
    ]) {
      assert.deepEqual(generalized(text), bad, text);
    }
    // without an offset any year is a moment, and so is an offset of zero
    assert.deepEqual(generalized('18990101000000Z'), { time: '1899-01-01T00:00:00Z', canonical: true });
    assert.deepEqual(generalized('00000101000000+0000'), { time: '0000-01-01T00:00:00Z', canonical: false });
    assert.deepEqual(generalized('18991231233000-0100'), { time: '1900-01-01T00:30:00Z', canonical: false });
    assert.deepEqual(generalized('00000229000000Z'), { time: '0000-02-29T00:00:00Z', canonical: true });
  });
});

describe('readVersion', () => {
  test('counts as people do, any INTEGER OpenSSL reads', () => {
    assert.equal(readVersion('02'), 3);
    assert.equal(readVersion('00'), 1);
    // openssl x509 3.5.5 prints these as Unknown (3), Unknown (-1)
    assert.equal(readVersion('03'), 4);
    assert.equal(readVersion('ff'), 0);
    assert.equal(readVersion('fe'), -1);
    assert.equal(readVersion('1ffffffffffffe'), Number.MAX_SAFE_INTEGER);
    // beyond a safe integer: the parse result gives versionDer
    assert.equal(readVersion('1fffffffffffff'), undefined);
    assert.equal(readVersion('0100000000000000'), undefined);
    // and below one
    assert.equal(readVersion('dfffffffffffff'), undefined);
    assert.equal(readVersion('e0000000000000'), Number.MIN_SAFE_INTEGER);
  });

  test('refuses what OpenSSL refuses as it decodes', () => {
    for (const content of ['', '0002', 'ff80', 'zz']) assert.throws(() => readVersion(content), RangeError, content);
  });
});
