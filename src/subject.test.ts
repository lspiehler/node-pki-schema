import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import {
  PRINTABLE,
  SUBJECT_LIMITS,
  SUBJECT_OIDS,
  SUBJECT_TYPES,
  attributeOid,
  checkAttribute,
  checkSubject,
  naturalEncoding,
  orderSubject,
  readStringValue,
  stringValueDer,
  type ParsedEncoding,
  type TextAttribute,
  type LimitedType,
  type Subject,
} from './subject.ts';

const STEP = 'create CSR';
const MAIL = '0.9.2342.19200300.100.1.3';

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

const one = (type: string, value: string, encoding?: TextAttribute['encoding']): Subject => [
  [encoding === undefined ? { type, value } : { type, value, encoding }],
];

const refusesSubject = (subject: unknown, message: RegExp) =>
  refuses(() => {
    checkSubject(STEP, 'subject', subject);
  }, message);

describe('checkSubject: shape', () => {
  test('takes an empty subject, named types, object identifiers and multi-valued RDNs', () => {
    for (const subject of [
      [],
      one('commonName', 'host01'),
      one('2.5.4.97', 'VATDE-123'),
      one('1.2.3.4.5', 'Ü'),
      [
        [
          { type: 'organizationalUnitName', value: 'a' },
          { type: 'organizationalUnitName', value: 'b' },
        ],
        [{ type: 'commonName', value: 'x', encoding: 'printable' }],
      ],
      SUBJECT_TYPES.map((type) => [
        { type, value: type === 'countryName' || type.endsWith('CountryName') ? 'US' : 'x' },
      ]),
    ]) {
      checkSubject(STEP, 'subject', subject);
    }
  });

  test('refuses anything but a list of RDNs', () => {
    for (const subject of [undefined, null, 'CN=x', {}, { 0: [] }]) {
      refusesSubject(subject, /^create CSR: subject must be a list of RDNs \(an empty list is an empty subject\)$/);
    }
  });

  test('refuses an RDN that is empty or not a list, with an example', () => {
    for (const rdn of [[], {}, { type: 'commonName', value: 'x' }, 'x', null]) {
      refusesSubject(
        [one('commonName', 'a')[0], rdn],
        /subject\[1\] must be a non-empty list of attributes, such as \[\{ type: 'commonName', value: 'host01' \}\]/,
      );
    }
  });

  test('refuses an attribute that is not a plain object, or that has a field of another name', () => {
    refusesSubject([[{ type: 'commonName', value: 'x', mask: 'ia5' }]], /subject\[0\]\[0\] has no option "mask"/);
    refusesSubject([['commonName']], /subject\[0\]\[0\] must be a plain object/);
    refusesSubject([[new Date()]], /subject\[0\]\[0\] must be a plain object/);
  });

  test('refuses a type it does not know, naming the types it does', () => {
    for (const type of ['cn', 'CN', 'mail', 'toString', '', '1', '1.50.3', 1, undefined]) {
      refusesSubject(
        [[{ type, value: 'x' }]],
        /subject\[0\]\[0\]\.type ".*" isn't a known subject type; use one of domainComponent, countryName, .*, or an object identifier/,
      );
    }
    const error = refusesSubject([[{ type: 'cn', value: 'x' }]], /type "cn"/);
    assert.ok(error.reason.includes(SUBJECT_TYPES.join(', ')));
  });

  test('checks an identifier of any length without overflowing the stack', () => {
    const oid = `1${'.2'.repeat(4_000_000)}.x`;
    refusesSubject([[{ type: oid, value: 'x' }]], /isn't a known subject type/);
  });

  test('refuses values that are empty, not text, or would be written as other characters', () => {
    refusesSubject(one('commonName', ''), /subject\[0\]\[0\]\.value must be a non-empty string/);
    refusesSubject([[{ type: 'commonName' }]], /subject\[0\]\[0\]\.value must be a non-empty string/);
    refusesSubject([[{ type: 'commonName', value: 1 }]], /value must be a non-empty string/);
    refusesSubject(one('commonName', 'a\nb'), /control character/);
    refusesSubject(one('commonName', 'a\ud800b'), /lone surrogate/);
  });

  test('names the place of the refused attribute', () => {
    refusesSubject(
      [
        one('commonName', 'a')[0],
        [
          { type: 'title', value: 'x' },
          { type: 'commonName', value: '' },
        ],
      ],
      /^create CSR: subject\[1\]\[1\]\.value must be a non-empty string$/,
    );
    refuses(() => {
      checkSubject(STEP, 'extensions[0].names[0].value', one('commonName', ''));
    }, /^create CSR: extensions\[0\]\.names\[0\]\.value\[0\]\[0\]\.value must be/);
  });
});

describe('checkSubject: limits', () => {
  test('every limit is on a named type or mail', () => {
    const named: readonly string[] = SUBJECT_TYPES;
    for (const type of Object.keys(SUBJECT_LIMITS)) assert.ok(type === 'mail' || named.includes(type), type);
  });

  // a value of `length` characters that suits the type's characters
  const valueOf = (length: number) => 'a'.repeat(length);

  for (const [type, limits] of Object.entries(SUBJECT_LIMITS) as [
    LimitedType,
    (typeof SUBJECT_LIMITS)[LimitedType],
  ][]) {
    const given = type === 'mail' ? MAIL : type;
    const oid = type === 'mail' ? MAIL : SUBJECT_OIDS[type];

    test(`${type}: takes values within its limits, named or by object identifier`, () => {
      const lengths = [limits?.min ?? 1, limits?.max ?? 1000];
      for (const length of lengths) {
        checkSubject(STEP, 'subject', one(given, valueOf(length)));
        checkSubject(STEP, 'subject', one(oid, valueOf(length)));
      }
    });

    if (limits?.max !== undefined) {
      const max = limits.max;
      test(`${type}: refuses a value over ${max} characters, named or by object identifier`, () => {
        const message =
          limits.min === max
            ? new RegExp(`subject\\[0\\]\\[0\\]\\.value must be exactly ${max} characters for ${type}$`)
            : new RegExp(`subject\\[0\\]\\[0\\]\\.value is ${max + 1} characters; ${type} allows at most ${max}$`);
        refusesSubject(one(given, valueOf(max + 1)), message);
        refusesSubject(one(oid, valueOf(max + 1)), message);
      });
    }

    if (limits?.min !== undefined && limits.min > 1) {
      const min = limits.min;
      test(`${type}: refuses a value under ${min} characters, named or by object identifier`, () => {
        const message = new RegExp(`subject\\[0\\]\\[0\\]\\.value must be exactly ${min} characters for ${type}$`);
        refusesSubject(one(given, valueOf(min - 1)), message);
        refusesSubject(one(oid, valueOf(min - 1)), message);
      });
    }

    if (limits?.characters === 'printable') {
      test(`${type}: refuses characters a PrintableString can't hold`, () => {
        const length = limits.min ?? 3;
        for (const bad of ['_', '*', '@', 'é', '&']) {
          const value = `${bad}${'a'.repeat(length - 1)}`;
          refusesSubject(
            one(given, value),
            new RegExp(
              `subject\\[0\\]\\[0\\]\\.value must be a PrintableString for ${type}: letters, digits, space and ' \\( \\) \\+ , - \\. / : = \\?$`,
            ),
          );
          refusesSubject(one(oid, value), new RegExp(`PrintableString for ${type}`));
        }
        checkSubject(STEP, 'subject', one(given, `A1 '()+,-./:=?`.slice(0, limits.max ?? 100).padEnd(length, 'a')));
      });
    }

    if (limits?.characters === 'ascii') {
      test(`${type}: refuses characters beyond ASCII, as an IA5String`, () => {
        for (const value of ['ü@example.com', 'a😀']) {
          refusesSubject(
            one(given, value),
            new RegExp(`subject\\[0\\]\\[0\\]\\.value must be ASCII: ${type} is an IA5String$`),
          );
          refusesSubject(one(oid, value), new RegExp(`must be ASCII: ${type} is an IA5String`));
        }
        checkSubject(STEP, 'subject', one(given, 'a_b@c*'));
      });
    }
  }

  test('types without limits take any length', () => {
    checkSubject(STEP, 'subject', one('title', 'x'.repeat(100_000)));
    checkSubject(STEP, 'subject', one('1.2.3.4', 'x'.repeat(100_000)));
  });

  test('counts characters as code points, so a character beyond U+FFFF counts once', () => {
    checkSubject(STEP, 'subject', one('commonName', '😀'.repeat(64)));
    checkSubject(STEP, 'subject', one('commonName', 'ü'.repeat(64)));
    refusesSubject(one('commonName', '😀'.repeat(65)), /is 65 characters; commonName allows at most 64/);
    refusesSubject(one('commonName', `${'😀'.repeat(32)}a`.repeat(2)), /is 66 characters/);
  });

  test("ports cert3's refusals", () => {
    refusesSubject(
      one('commonName', 'a'.repeat(65)),
      /^create CSR: subject\[0\]\[0\]\.value is 65 characters; commonName allows at most 64$/,
    );
    refusesSubject(one('countryName', 'USA'), /exactly 2 characters for countryName/);
    refusesSubject(one('2.5.4.3', 'a'.repeat(65)), /commonName allows at most 64/);
    refusesSubject(one('2.5.4.6', 'USA'), /exactly 2 characters for countryName/);
    refusesSubject(one('serialNumber', 'a*b'), /PrintableString for serialNumber/);
    refusesSubject(one('emailAddress', 'ü@example.com'), /must be ASCII: emailAddress is an IA5String/);
    refusesSubject(one(MAIL, 'a'.repeat(257)), /is 257 characters; mail allows at most 256/);
    checkSubject(STEP, 'subject', one(MAIL, 'a'.repeat(256)));
  });
});

describe('checkSubject: encoding', () => {
  test('takes an encoding that can hold the value', () => {
    for (const subject of [
      one('commonName', 'Ünï', 'utf8'),
      one('commonName', 'unit', 'printable'),
      one('commonName', 'a_b@c', 'ia5'),
      one('1.2.3.4.5', 'x', 'printable'),
      one('countryName', 'US', 'printable'),
      one('2.5.4.6', 'US', 'printable'),
      one('emailAddress', 'a@b', 'ia5'),
      one(MAIL, 'a@b', 'ia5'),
      one('domainComponent', 'example', 'ia5'),
    ]) {
      checkSubject(STEP, 'subject', subject);
    }
  });

  test('refuses an encoding it does not know', () => {
    for (const encoding of ['bmp', 'UTF8', '', null, 1]) {
      refusesSubject(
        [[{ type: 'commonName', value: 'a', encoding }]],
        /^create CSR: subject\[0\]\[0\]\.encoding must be utf8 or printable or ia5$/,
      );
    }
  });

  test('refuses a string type the attribute never takes, naming the one it does', () => {
    refusesSubject(
      one('countryName', 'US', 'utf8'),
      /^create CSR: subject\[0\]\[0\]\.encoding must be printable, the only string type countryName takes; or leave it out$/,
    );
    refusesSubject(one('2.5.4.6', 'US', 'ia5'), /must be printable, the only string type countryName takes/);
    refusesSubject(one('emailAddress', 'a@b', 'utf8'), /must be ia5, the only string type emailAddress takes/);
    refusesSubject(one(MAIL, 'a@b', 'printable'), /must be ia5, the only string type mail takes/);
    refusesSubject(one('dnQualifier', 'x', 'utf8'), /must be printable, the only string type dnQualifier takes/);
  });

  test("refuses an encoding that can't hold the value", () => {
    refusesSubject(
      one('commonName', 'a_b', 'printable'),
      /^create CSR: subject\[0\]\[0\]\.value has characters a PrintableString can't hold; use encoding utf8, or only letters, digits, space and ' \( \) \+ , - \. \/ : = \?$/,
    );
    refusesSubject(
      one('commonName', 'é', 'ia5'),
      /^create CSR: subject\[0\]\[0\]\.value must be ASCII: its encoding is ia5$/,
    );
    refusesSubject(one('1.2.3.4', 'é', 'ia5'), /must be ASCII: its encoding is ia5/);
  });

  test('checks the limits before the encoding', () => {
    refusesSubject(one('countryName', 'USA', 'utf8'), /exactly 2 characters for countryName/);
  });
});

describe('PRINTABLE', () => {
  test("holds letters, digits, space and ' ( ) + , - . / : = ? only", () => {
    assert.ok(PRINTABLE.test(`AZaz09 '()+,-./:=?`));
    assert.ok(PRINTABLE.test(''));
    for (const character of ['_', '*', '@', '&', '!', '"', ';', 'é', '\n'])
      assert.ok(!PRINTABLE.test(character), character);
  });
});

describe('attributeOid', () => {
  test("gives a named type's identifier, and an identifier as it is", () => {
    assert.equal(attributeOid('commonName'), '2.5.4.3');
    assert.equal(attributeOid('countryName'), '2.5.4.6');
    assert.equal(attributeOid('domainComponent'), '0.9.2342.19200300.100.1.25');
    assert.equal(attributeOid('2.5.4.3'), '2.5.4.3');
    assert.equal(attributeOid('1.2.3.4'), '1.2.3.4');
    assert.equal(attributeOid(MAIL), MAIL);
  });

  test('every named type has its own identifier', () => {
    for (const type of SUBJECT_TYPES) assert.match(attributeOid(type), /^[0-2](\.(0|[1-9][0-9]*))+$/, type);
    assert.equal(new Set(SUBJECT_TYPES.map(attributeOid)).size, SUBJECT_TYPES.length);
    assert.deepEqual(Object.keys(SUBJECT_OIDS), [...SUBJECT_TYPES]);
  });

  test("doesn't take an object property for a type", () => {
    assert.equal(attributeOid('toString'), 'toString');
    assert.equal(attributeOid('mail'), 'mail');
  });
});

describe('naturalEncoding', () => {
  const natural = (type: string, value: string, encoding: 'default' | 'printableWherePossible' = 'default') =>
    naturalEncoding({ type, value }, encoding);

  test("'default' writes PrintableString for countries, serial numbers and dnQualifier, IA5String for dc and email, UTF8String for the rest", () => {
    for (const type of ['countryName', 'jurisdictionCountryName', 'serialNumber', 'dnQualifier']) {
      assert.equal(natural(type, 'US'), 'printable', type);
      assert.equal(natural(attributeOid(type), 'US'), 'printable', type);
    }
    for (const type of ['domainComponent', 'emailAddress', MAIL, '1.2.840.113549.1.9.1']) {
      assert.equal(natural(type, 'a'), 'ia5', type);
    }
    for (const type of ['commonName', 'organizationName', 'title', '2.5.4.3', 'unstructuredName']) {
      assert.equal(natural(type, 'plain'), 'utf8', type);
    }
  });

  test("'printableWherePossible' picks PrintableString per value, UTF8String otherwise", () => {
    assert.equal(natural('commonName', 'plain', 'printableWherePossible'), 'printable');
    assert.equal(natural('2.5.4.3', 'plain', 'printableWherePossible'), 'printable');
    assert.equal(natural('title', 'a_b', 'printableWherePossible'), 'utf8');
    assert.equal(natural('title', 'Ünï', 'printableWherePossible'), 'utf8');
    assert.equal(natural('emailAddress', 'a', 'printableWherePossible'), 'ia5');
    assert.equal(natural('countryName', 'US', 'printableWherePossible'), 'printable');
  });

  test('is undefined for a type outside SUBJECT_TYPES, which OpenSSL has rules of its own for', () => {
    for (const type of ['2.5.4.98', '1.2.643.3.131.1.1', '2.5.4.100', '1.2.3.4']) {
      assert.equal(natural(type, 'x'), undefined, type);
      assert.equal(natural(type, 'x', 'printableWherePossible'), undefined, type);
    }
  });
});

describe('orderSubject', () => {
  const rdn = (type: string) => [{ type, value: type }];

  test("'asGiven' keeps the subject as it is", () => {
    const subject = [rdn('commonName'), rdn('countryName')];
    assert.equal(orderSubject(subject, 'asGiven'), subject);
  });

  test("'recommended' sorts by the Baseline Requirements order", () => {
    const subject = [
      rdn('commonName'),
      rdn('organizationalUnitName'),
      rdn('organizationName'),
      rdn('localityName'),
      rdn('stateOrProvinceName'),
      rdn('countryName'),
      rdn('domainComponent'),
    ];
    assert.deepEqual(
      orderSubject(subject, 'recommended').map((each) => each[0]!.type),
      [
        'domainComponent',
        'countryName',
        'stateOrProvinceName',
        'localityName',
        'organizationName',
        'organizationalUnitName',
        'commonName',
      ],
    );
    assert.deepEqual(subject[0], rdn('commonName'));
  });

  test('keeps repeated types in the order given, and puts other types last in the order given', () => {
    const subject = [
      rdn('1.2.3.4'),
      [{ type: 'domainComponent', value: 'example' }],
      rdn('commonName'),
      rdn('1.2.3.5'),
      [{ type: 'domainComponent', value: 'com' }],
    ];
    assert.deepEqual(orderSubject(subject, 'recommended'), [
      [{ type: 'domainComponent', value: 'example' }],
      [{ type: 'domainComponent', value: 'com' }],
      rdn('commonName'),
      rdn('1.2.3.4'),
      rdn('1.2.3.5'),
    ]);
  });

  test('ranks a multi-valued RDN by its earliest type', () => {
    const multi = [
      { type: 'commonName', value: 'a' },
      { type: 'countryName', value: 'US' },
    ];
    assert.deepEqual(orderSubject([rdn('stateOrProvinceName'), multi], 'recommended'), [
      multi,
      rdn('stateOrProvinceName'),
    ]);
  });

  test('orders an RDN of any length without overflowing the call stack', () => {
    const long = Array.from({ length: 200_000 }, () => ({ type: 'commonName', value: 'a' }));
    const ordered = orderSubject([long, [{ type: 'organizationName', value: 'o' }]], 'recommended');
    // compared by identity: a failing deep comparison would print 200,000 attributes
    assert.ok(ordered.length === 2 && ordered[1] === long);
  });

  test('an empty subject stays empty', () => {
    assert.deepEqual(orderSubject([], 'recommended'), []);
  });
});

describe('checkSubject: der values', () => {
  test('takes a value as one DER element, for any type', () => {
    checkSubject(STEP, 'subject', [
      [{ type: 'commonName', der: '0c0461626364' }],
      [{ type: 'countryName', der: '0c025553' }],
      [{ type: '1.2.3.4', der: '3003010100' }],
    ]);
  });

  test('refuses der beside a value or an encoding, and der that is not one element', () => {
    refusesSubject(
      [[{ type: 'commonName', value: 'a', der: '0c0161' }]],
      /^create CSR: subject\[0\]\[0\] has der and a value or encoding; give the value as text, or der alone$/,
    );
    refusesSubject([[{ type: 'commonName', encoding: 'utf8', der: '0c0161' }]], /has der and a value or encoding/);
    for (const der of ['', '0c02', '0c0261', '0c01610500']) {
      refusesSubject(
        [[{ type: 'commonName', der }]],
        /^create CSR: subject\[0\]\[0\]\.der must be one DER element in hex with a minimal tag and length \(the whole value\), such as 0c0461626364$/,
      );
    }
    for (const der of ['0c0', 'zz', 1]) {
      refusesSubject(
        [[{ type: 'commonName', der }]],
        /^create CSR: subject\[0\]\[0\]\.der must be hex in whole bytes: one DER element \(the whole value\), such as 0c0461626364$/,
      );
    }
    refusesSubject([[{ type: 'nope', der: '0c0161' }]], /subject\[0\]\[0\]\.type "nope" isn't a known subject type/);
  });

  test('checkAttribute checks one attribute as checkSubject does', () => {
    checkAttribute(STEP, 'subject[0][0]', { type: 'commonName', value: 'a', encoding: 'printable' });
    refuses(() => {
      checkAttribute(STEP, 'subject[1][0]', { type: 'countryName', value: 'US', encoding: 'utf8' });
    }, /^create CSR: subject\[1\]\[0\]\.encoding must be printable, the only string type countryName takes; or leave it out$/);
  });
});

describe('string values', () => {
  const vectors: [ParsedEncoding, string, string][] = [
    ['utf8', '\u00e9', '0c02c3a9'],
    ['utf8', '\u{1f600}', '0c04f09f9880'],
    ['printable', 'AB', '13024142'],
    ['ia5', 'a@b', '1603614062'],
    ['teletex', '\u00e9', '1401e9'],
    ['numeric', '12 3', '120431322033'],
    ['bmp', '\u00e9', '1e0200e9'],
    ['universal', 'A', '1c0400000041'],
    ['universal', '\u{1f600}', '1c040001f600'],
    // octets OpenSSL reads one by one, whatever the type allows
    ['printable', 'a\u00ff\u0000', '130361ff00'],
  ];

  test('stringValueDer writes each string type, and readStringValue reads it back', () => {
    for (const [encoding, value, der] of vectors) {
      assert.equal(stringValueDer(STEP, 'subject[0][0]', encoding, value), der, `${encoding} ${value}`);
      assert.equal(readStringValue(encoding, der.slice(4)), value, `${encoding} ${der}`);
    }
  });

  test('stringValueDer writes a long value with a long-form length', () => {
    const der = stringValueDer(STEP, 'subject[0][0]', 'utf8', 'a'.repeat(300));
    assert.equal(der.slice(0, 8), '0c82012c');
    assert.equal(der.length, 8 + 600);
    assert.equal(stringValueDer(STEP, 'subject[0][0]', 'utf8', 'a'.repeat(128)).slice(0, 6), '0c8180');
  });

  test('stringValueDer refuses what the string type cannot hold', () => {
    for (const encoding of ['printable', 'ia5', 'teletex', 'numeric'] as const) {
      refuses(
        () => {
          stringValueDer(STEP, 'subject[0][0]', encoding, 'a\u0100');
        },
        new RegExp(
          `^create CSR: subject\\[0\\]\\[0\\]\\.value has a character beyond U\\+00FF, which encoding ${encoding} holds as one octet each; use encoding utf8$`,
        ),
      );
    }
    refuses(() => {
      stringValueDer(STEP, 'subject[0][0]', 'bmp', '\u{1f600}');
    }, /value has a character beyond U\+FFFF, which a BMPString can't hold; use encoding utf8$/);
    for (const encoding of ['utf8', 'bmp', 'universal'] as const) {
      refuses(() => {
        stringValueDer(STEP, 'subject[0][0]', encoding, 'a\ud800');
      }, /value isn't well-formed Unicode \(it holds a lone surrogate\); remove it$/);
    }
  });

  test('readStringValue refuses an encoding it does not know and content that is not hex', () => {
    assert.throws(() => readStringValue('visible' as ParsedEncoding, '41'), /visible isn't a string type a name holds/);
    for (const content of ['41zz', '414', 'zz']) {
      assert.throws(() => readStringValue('ia5', content), /the content must be hex in whole bytes/);
    }
    assert.equal(readStringValue('utf8', ''), '');
    assert.equal(readStringValue('bmp', '00E9'), '\u00e9');
  });

  test('readStringValue refuses what OpenSSL refuses', () => {
    // each of these in a subject makes openssl x509 3.5.5 refuse the whole certificate (run 2026-12-24): a BMPString
    // is UCS-2, so even a surrogate pair is refused
    assert.throws(() => readStringValue('bmp', 'd83dde00'), /surrogate/);
    assert.throws(() => readStringValue('utf8', 'f4908080'), /isn't valid UTF-8/);
    assert.throws(() => readStringValue('utf8', 'c3'), /isn't valid UTF-8/);
    assert.throws(() => readStringValue('utf8', 'eda080'), /isn't valid UTF-8/);
    assert.throws(() => readStringValue('utf8', 'c0af'), /isn't valid UTF-8/);
    assert.throws(() => readStringValue('bmp', '00e900'), /length isn't a multiple of 2/);
    assert.throws(() => readStringValue('bmp', 'd83dde00'), /surrogate/);
    assert.throws(() => readStringValue('universal', '000000'), /length isn't a multiple of 4/);
    assert.throws(() => readStringValue('universal', '00110000'), /past U\+10FFFF/);
    // a byte order mark is a character like any other
    assert.equal(readStringValue('utf8', 'efbbbf61'), '\ufeffa');
  });

  test('readStringValue reads a long value', () => {
    assert.equal(readStringValue('universal', '00000061'.repeat(200_000)).length, 200_000);
  });
});
