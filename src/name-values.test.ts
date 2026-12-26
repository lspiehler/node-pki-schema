// Holds nameValueForm to OpenSSL: every row of fixtures/name-values.json is a subject value openssl x509 3.5 was run
// on (scripts/name-value-oracle.mjs writes it), with what OpenSSL did: refused it, or read it as text or as der.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { describe, test } from 'node:test';
import { isOneDerElement } from './checks.ts';
import { checkContent } from './content.ts';
import { checkCrl } from './crl.ts';
import { Refusal } from './errors.ts';
import { checkExtension } from './extensions.ts';
import type { NameValueOracle, NameValueRow } from './name-value-oracle.ts';
import { signOptionsFrom, type ParsedCertificate } from './parsed.ts';
import { checkAttribute, hasCutZeroLength, nameValueForm } from './subject.ts';

const fixture = JSON.parse(
  await readFile(new URL('../fixtures/name-values.json', import.meta.url), 'utf8'),
) as NameValueOracle;

/** The text OpenSSL's RFC 2253 output shows for a value with nothing it escapes */
function plain(printed: string | undefined): string | undefined {
  return printed === undefined || /[\\#]/.test(printed) ? undefined : printed;
}

describe(`nameValueForm agrees with ${fixture.openssl}`, () => {
  test('on every row of the fixture', () => {
    const wrong: string[] = [];
    for (const row of fixture.rows) {
      const form = nameValueForm(row.value);
      const ours = form === undefined ? 'refused' : 'der' in form ? 'der' : 'text';
      if (ours !== row.outcome) wrong.push(`${row.value}: OpenSSL ${row.outcome}, nameValueForm ${ours}`);
      else if (form !== undefined && 'der' in form && form.der !== row.value) wrong.push(`${row.value}: der changed`);
      else if (form !== undefined && 'value' in form) {
        const shown = plain(row.printed);
        if (shown !== undefined && form.value !== shown)
          wrong.push(`${row.value}: text ${form.value}, OpenSSL ${shown}`);
      }
    }
    assert.deepEqual(wrong, []);
  });

  test('the fixture covers each outcome, constructed strings, high-tag forms and deep indefinite SEQUENCEs', () => {
    const has = (match: (row: NameValueRow) => boolean) => fixture.rows.some(match);
    for (const outcome of ['text', 'der', 'refused'])
      assert.ok(
        has((row) => row.outcome === outcome),
        outcome,
      );
    assert.ok(has((row) => row.identifier === '3e' && row.outcome === 'der'));
    assert.ok(has((row) => row.identifier === '2c' && row.outcome === 'refused'));
    assert.ok(has((row) => row.identifier.startsWith('1f') && row.outcome === 'text'));
    // indefinite SEQUENCEs nested deeper than strings may nest, which OpenSSL keeps as sent
    assert.ok(has((row) => row.value.startsWith('3080'.repeat(7)) && row.outcome === 'der'));
    assert.ok(has((row) => row.value.startsWith('3080'.repeat(7)) && row.outcome === 'refused'));
    assert.ok(has((row) => row.value.startsWith('3080'.repeat(1000)) && row.outcome === 'der'));
  });
});

describe('a long-form zero length at the end of its container', () => {
  const { refusedBy, readBy, rows } = fixture.cutZeroLengths;
  const cut = (value: string) => hasCutZeroLength(Buffer.from(value, 'hex'), 0, value.length / 2);

  test(`is read by nameValueForm as ${readBy} reads it, and found by hasCutZeroLength`, () => {
    assert.match(refusedBy, /^OpenSSL 3\.5\.[0-8] /);
    assert.ok(rows.length > 0);
    for (const row of rows) {
      const form = nameValueForm(row.value);
      assert.ok(form !== undefined, row.value);
      assert.equal('der' in form ? 'der' : 'text', row.outcome, row.value);
      assert.ok(cut(row.value), row.value);
    }
  });

  test(`is found in no string ${fixture.openssl} reads`, () => {
    // a SEQUENCE is kept as sent, so what is in it doesn't count
    const strings = fixture.rows.filter((row) => row.outcome !== 'refused' && nameValueTag(row) !== 16);
    assert.ok(strings.some((row) => row.value === '2c050c81000c00'));
    assert.deepEqual(
      strings.filter((row) => cut(row.value)),
      [],
    );
  });

  test('counts up to the limit given, not the end of the bytes', () => {
    const bytes = Buffer.from('ff24030481000000', 'hex');
    assert.ok(hasCutZeroLength(bytes, 1, 6));
    assert.ok(hasCutZeroLength(bytes, 1, 8), 'a piece is held to the string it is in');
    assert.ok(hasCutZeroLength(bytes, 3, 6));
    assert.ok(!hasCutZeroLength(bytes, 3, 7));
    assert.ok(!hasCutZeroLength(bytes, 8, 8), 'nothing there');
  });

  test('is refused when signing, in every string type sent as one DER element', () => {
    const der = rows.filter((row) => isOneDerElement(row.value));
    assert.ok(der.length > 30);
    for (const row of der) {
      const given = { type: 'title', der: row.value };
      assert.ok(
        !takes(() => {
          checkAttribute('sign certificate', 'subject[0][0]', given);
        }),
        row.value,
      );
    }
  });
});

/** The value's tag number, from its identifier octets in either form */
function nameValueTag({ identifier }: NameValueRow): number {
  const octets = Buffer.from(identifier, 'hex');
  const first = (octets[0] ?? 0) & 0x1f;
  return first === 0x1f ? octets.subarray(1).reduce((tag, octet) => tag * 128 + (octet & 0x7f), 0) : first;
}

/** Whether `check` takes what it is given; anything it throws but a Refusal fails the test */
function takes(check: () => unknown): boolean {
  try {
    check();
    return true;
  } catch (error) {
    assert.ok(error instanceof Refusal, String(error));
    return false;
  }
}

describe('a name value given as der', () => {
  // checkDerElement refuses the other rows, BER, before it asks whether OpenSSL reads the value in a name
  const der = fixture.rows.filter((row) => isOneDerElement(row.value));

  test(`is taken exactly when ${fixture.openssl} reads it in a name`, () => {
    assert.ok(der.some((row) => row.outcome === 'der') && der.some((row) => row.outcome === 'text'));
    const wrong = der.filter(
      (row) =>
        takes(() => {
          checkAttribute('sign certificate', 'subject[0][0]', { type: 'title', der: row.value });
        }) !==
        (row.outcome !== 'refused'),
    );
    assert.deepEqual(wrong, []);
  });

  test('refuses a wrong type and wrong content each with its own text', () => {
    const refusal = (value: string) => {
      try {
        checkAttribute('sign certificate', 'subject[0][0]', { type: 'title', der: value });
      } catch (error) {
        return error instanceof Refusal ? error.reason : String(error);
      }
      return 'taken';
    };
    for (const [value, byte] of [
      ['0500', '05'], // NULL
      ['0101ff', '01'], // BOOLEAN
      ['020101', '02'], // INTEGER
      ['040161', '04'], // OCTET STRING
      ['170161', '17'], // UTCTime
      ['1a0161', '1a'], // VisibleString
      ['3100', '31'], // SET
      ['1000', '10'], // a primitive SEQUENCE
      ['800161', '80'], // context tags, the second with UTF8String's number
      ['8c0161', '8c'],
      ['1f200141', '1f'], // tag 32
    ] as const)
      assert.equal(
        refusal(value),
        `subject[0][0].der starts with byte ${byte}, which isn't a type OpenSSL reads in a name; give the value as text`,
      );
    for (const [value, byte] of [
      ['0c01ff', '0c'], // not UTF-8
      ['1e0161', '1e'], // half a character
      ['1c03000061', '1c'],
      ['1e02d800', '1e'], // a surrogate
      ['03020841', '03'], // a BIT STRING with 8 unused bits
      ['0300', '03'], // and one without the count
      ['2c030c01c3', '2c'], // pieces that join to half a character
      ['2c01ff', '2c'], // pieces that don't join
      ['2c020000', '2c'],
      ['2c0f2c0d2c0b2c092c072c052c030c0141', '2c'], // pieces 6 deep
      ['2c030c8100', '2c'], // a cut zero length
    ] as const)
      assert.equal(
        refusal(value),
        `subject[0][0].der starts with byte ${byte}, but its content isn't valid for that type; give valid content, in one piece`,
      );
  });

  test('is held to the same rule in every directory name, where a raw form still takes any bytes', () => {
    const name = (value: string) => [[{ type: 'title', der: value }]];
    const dirName = (value: string) => ({ type: 'dirName', value: name(value) });
    const extension = (given: Record<string, unknown>) => checkExtension('sign certificate', 'extensions[0]', given);
    const crlWith = (given: Record<string, unknown>) =>
      checkCrl('create CRL', {
        thisUpdate: '2026-12-24T18:00:00Z',
        nextUpdate: '2027-01-24T18:00:00Z',
        number: '0a',
        entries: [],
        ...given,
      });
    const crl = (given: Record<string, unknown>) => crlWith({ extensions: [given] });
    const places: ((value: string) => unknown)[] = [
      (value) => extension({ name: 'subjectAltName', names: [dirName(value)] }),
      (value) => extension({ name: 'nameConstraints', permitted: [dirName(value)] }),
      (value) => extension({ name: 'crlDistributionPoints', points: [{ crlIssuer: [dirName(value)] }] }),
      (value) => extension({ name: 'authorityInfoAccess', access: [{ method: 'ocsp', location: dirName(value) }] }),
      (value) => crl({ name: 'issuingDistributionPoint', fullName: [dirName(value)] }),
      (value) => crl({ name: 'issuingDistributionPoint', nameRelativeToCRLIssuer: name(value)[0] }),
      (value) => crl({ name: 'freshestCRL', points: [{ fullName: [dirName(value)] }] }),
      (value) =>
        crlWith({
          entries: [
            {
              serialNumber: '01',
              revocationDate: '2026-12-24T18:00:00Z',
              certificateIssuer: [dirName(value)],
            },
          ],
          extensions: [{ name: 'issuingDistributionPoint', indirectCRL: true }],
        }),
    ];
    places.forEach((place, i) => {
      assert.ok(
        takes(() => place('0c0161')),
        `place ${i} takes a UTF8String`,
      );
      // OpenSSL reads 0c01ff in a relative name, but can't verify a certificate that matches it (decision 25)
      for (const value of ['0500', '0c01ff', '2c030c8100'])
        assert.ok(!takes(() => place(value)), `place ${i} refuses ${value}`);
    });
    // [4] { SEQUENCE { SET { SEQUENCE { title, NULL } } } }: as a raw name, and in the whole extension
    const raw = 'a40d300b31093007060355040c0500';
    extension({ name: 'subjectAltName', names: [{ type: 'raw', der: raw }] });
    extension({ oid: '2.5.29.17', critical: false, der: `300f${raw}` });
    crl({ name: 'issuingDistributionPoint', fullName: [{ type: 'raw', der: raw }] });
  });

  test('from a parse result signs again when it is DER every OpenSSL 3.5 reads', () => {
    const values = der.flatMap((row) => {
      const form = nameValueForm(row.value);
      return form === undefined ? [] : [{ type: 'title', ...form }];
    });
    const subject = values.map((value) => [value]);
    const parsed: ParsedCertificate = {
      subject,
      issuer: [],
      validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' },
      extensions: [
        {
          name: 'subjectAltName',
          critical: false,
          names: values.map((value) => ({ type: 'dirName', value: [[value]] })),
        },
      ],
      ordering: 'asGiven',
      version: 3,
      serialNumber: '01',
      publicKey: { algorithm: 'ED25519', der: '' },
      signatureAlgorithm: { scheme: 'pure', algorithm: 'ED25519' },
    };
    checkContent('sign certificate', { ...signOptionsFrom(parsed) }, 'certificate');
  });
});
