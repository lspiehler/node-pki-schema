import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { describe, test } from 'node:test';
import * as algorithms from './algorithms.ts';
import * as checks from './checks.ts';
import * as constraints from './constraints.ts';
import * as content from './content.ts';
import * as crl from './crl.ts';
import * as extensions from './extensions.ts';
import * as key from './key.ts';
import * as locations from './locations.ts';
import * as names from './names.ts';
import * as parsed from './parsed.ts';
import * as subject from './subject.ts';
import type { CertificateContent, CreateCsrOptions, SignOptions, SelfSignOptions } from './content.ts';
import { Refusal } from './errors.ts';

const STEP = 'sign certificate';

function refuses(run: () => unknown, message: string): void {
  assert.throws(run, (error: unknown) => error instanceof Refusal && error.message === `${STEP}: ${message}`);
}

describe('option lists', () => {
  test('name exactly the fields of their option types', () => {
    // a field added to a type and not to its list, or the other way round, fails the typecheck
    const contentFields = {
      subject: true,
      validity: true,
      extensions: true,
      serialNumber: true,
      ordering: true,
      stringEncoding: true,
      signature: true,
      signal: true,
    } satisfies Record<keyof CertificateContent, true>;
    const csrFields = {
      key: true,
      subject: true,
      extensions: true,
      attributes: true,
      ordering: true,
      stringEncoding: true,
      signature: true,
      signal: true,
    } satisfies Record<keyof CreateCsrOptions, true>;
    assert.deepEqual([...content.CONTENT_OPTIONS].sort(), Object.keys(contentFields).sort());
    const attributeFields = {
      challengePassword: true,
      challengePasswordEncoding: true,
      unstructuredName: true,
    } satisfies Record<keyof NonNullable<CreateCsrOptions['attributes']>, true>;
    assert.deepEqual([...content.CSR_OPTIONS].sort(), Object.keys(csrFields).sort());
    assert.deepEqual([...content.CSR_ATTRIBUTE_OPTIONS].sort(), Object.keys(attributeFields).sort());
    // a missing field fails the Record, an extra one the excess property check
    const signOnly = { csr: true, ca: true } satisfies Record<
      Exclude<keyof SignOptions, keyof CertificateContent>,
      true
    >;
    const selfSignOnly = { key: true } satisfies Record<Exclude<keyof SelfSignOptions, keyof CertificateContent>, true>;
    assert.deepEqual([Object.keys(signOnly), Object.keys(selfSignOnly)], [['csr', 'ca'], ['key']]);
  });
});

// any object, as callers without types can pass
const options = (given: object) => given as { signal?: AbortSignal };

describe('snapshot', () => {
  test('finds a hole that another property on the list would hide', () => {
    const holey = Object.assign(new Array<unknown>(1), { extra: 1 });
    refuses(() => checks.snapshot(STEP, options({ subject: [holey] })), 'subject[0] is a list with a missing item');
    // eslint-disable-next-line no-sparse-arrays -- the hole is the point
    const names = Object.assign([, { type: 'dns', value: 'a.example.com' }], { extra: 1 });
    refuses(() => checks.snapshot(STEP, options({ names })), 'names is a list with a missing item');
    // a property that looks like an index but is past the largest one
    // eslint-disable-next-line no-sparse-arrays -- the hole is the point
    const large = Object.assign(['a', , 'c'], { 4294967295: 'x' });
    refuses(() => checks.snapshot(STEP, options({ large })), 'large is a list with a missing item');
  });
});

describe('serial numbers', () => {
  test('as DER INTEGER contents get a zero octet only where the first byte would read as negative', () => {
    const contents = (given: string) => content.serialNumberContents(content.checkSerialNumber(STEP, given));
    assert.equal(contents('ff'), '00ff');
    assert.equal(contents('0080'), '0080');
    assert.equal(contents('7f'), '7f');
    assert.equal(contents('000001'), '01');
    for (let i = 0; i < 20; i++) {
      const random = content.checkSerialNumber(STEP, undefined);
      assert.equal(content.serialNumberContents(random), random, 'a random serial is already positive');
    }
  });
});

describe('RSA-PSS keys with only some parameters', () => {
  test('are checked like any other parameters, not taken as unrestricted', () => {
    const partial = { type: 'rsa-pss', details: { modulusLength: 2048, mgf1HashAlgorithm: 'sha512', saltLength: 20 } };
    refuses(
      () => key.chooseSignature(STEP, {}, partial),
      "this RSA-PSS key is restricted to unknown with MGF1 sha512 and a 20-byte salt, which isn't an encoding the CA/Browser Forum allows; use an RSA key, or one restricted to sha256, sha384 or sha512 for both with a salt as long as the hash",
    );
  });
});

describe('IP ranges written with an IPv4 tail', () => {
  test('keep the IPv6 bits above the tail', () => {
    const range = constraints.checkIpRange(STEP, 'value', '2001:db8:1:2:3:0:0.0.0.0/80');
    assert.equal(constraints.formatBits(range.addressBits, 6), '2001:db8:1:2:3:0:0:0');
    const wide = constraints.checkIpRange(STEP, 'value', '2001:db8::0.0.0.0/32');
    assert.equal(constraints.formatBits(wide.addressBits, 6), '2001:db8:0:0:0:0:0:0');
  });
});

describe('caller values in refusals', () => {
  // values snapshot keeps (a BigInt, a cycle) and values only a call without snapshot can get (a function, a symbol, an
  // object whose Symbol.toStringTag getter throws), at every place a refusal shows a caller's value
  const cycle: Record<string, unknown> = {};
  cycle.self = cycle;
  const tagThrows = Object.defineProperty({ toString: null, valueOf: null }, Symbol.toStringTag, {
    get() {
      throw new Error('hunter2');
    },
  });
  const secret = () => 'hunter2';
  const VALUES: unknown[] = [
    1n,
    cycle,
    tagThrows,
    secret,
    Symbol('hunter2'),
    Object(Symbol('hunter2')),
    [secret],
    { passphrase: 'hunter2' },
  ];

  function safely(run: () => unknown, kind: typeof Refusal | typeof RangeError = Refusal, message = /./): void {
    assert.throws(run, (error: unknown) => {
      assert.ok(error instanceof kind, String(error));
      assert.ok(!error.message.includes('hunter2'), error.message);
      assert.match(error.message, message);
      return true;
    });
  }

  test('a string shown in a refusal has its control characters escaped, so it forges no log line', () => {
    assert.throws(
      () => {
        constraints.checkNameConstraints(STEP, 'nameConstraints', {
          permitted: [{ type: 'dns', value: '.a\nb\u2028c' }],
        });
      },
      (error: unknown) =>
        error instanceof Refusal && !/[\n\u2028]/.test(error.message) && error.message.includes('\\n'),
    );
  });

  test('each refusal shows them without throwing anything else and without their contents', () => {
    const parsedCsr = {
      subject: [],
      requestedExtensions: [],
      requestedExtensionsFrom: 'pkcs9',
      attributes: { other: [] },
      ordering: 'asGiven',
      version: 1,
      publicKey: { algorithm: 'Ed25519', der: '' },
      signatureAlgorithm: { scheme: 'pure', algorithm: 'Ed25519' },
    };
    for (const value of VALUES) {
      safely(() => key.checkKeyAlgorithm(STEP, { algorithm: value }));
      safely(() => {
        subject.checkSubject(STEP, 'subject', [[{ type: value, value: 'a' }]]);
      });
      safely(() => {
        names.checkGeneralName(STEP, 'names[0]', { type: value, value: 'a' });
      });
      safely(() => {
        constraints.checkNameConstraints(STEP, 'nameConstraints', { permitted: [{ type: value, value: 'a' }] });
      });
      safely(() => {
        locations.checkAccess(STEP, 'access', [{ method: value, location: { type: 'uri', value: 'http://a' } }]);
      });
      safely(() => {
        extensions.checkExtensions(STEP, 'extensions', [{ name: value }], 'certificate');
      });
      safely(() => {
        extensions.checkExtensions(STEP, 'extensions', [{ name: 'keyUsage', usages: [value] }], 'certificate');
      });
      safely(() => crl.checkCrlExtensions(STEP, 'extensions', [{ name: value }], '01'));
      safely(
        () => parsed.csrOptionsFrom({ ...parsedCsr, version: value } as never),
        Refusal,
        /version .+ can't be signed again/,
      );
      safely(
        () => parsed.csrOptionsFrom({ ...parsedCsr, attributes: { other: [{ oid: value, values: [] }] } } as never),
        Refusal,
        /attributes\.other\[0\] \(.+\) is an attribute/,
      );
      safely(() => subject.readStringValue(value as never, ''), RangeError);
      safely(() => algorithms.signatureAlgorithmIdentifier({ scheme: 'pkcs1', hash: value } as never), RangeError);
      safely(() => algorithms.signatureAlgorithmIdentifier({ scheme: 'pure', algorithm: value } as never), RangeError);
      safely(() => algorithms.signatureAlgorithmIdentifier({ scheme: value } as never), RangeError);
    }
  });
});

describe('refusal texts', () => {
  /**
   * Every ${...} in a refusal's text, or in a reason notPem puts in one, outside shown(), quoted() and count(), with
   * how often it appears in each file: each was checked not to be a caller's value as given (a fixed name, a number, a value checked before, a constant).
   * A new one fails here until it is wrapped, or checked and added.
   */
  const KNOWN: Record<string, number> = {
    'checks.ts: path': 13,
    'checks.ts: hint': 1,
    'checks.ts: noun': 2,
    "checks.ts: allowed.join(', ')": 1,
    "checks.ts: choices.join(' or ')": 1,
    'checks.ts: what': 3,
    'checks.ts: example': 3,
    'checks.ts: value.length / 2': 1,
    'checks.ts: MAX_DER_BYTES': 1,
    'constraints.ts: path': 14,
    'constraints.ts: list': 1,
    'constraints.ts: type': 1,
    "constraints.ts: NAME_CONSTRAINT_TYPES.join(', ')": 2,
    'constraints.ts: isIP(host) === 4 ? 32 : 128': 1,
    'constraints.ts: example': 1,
    'constraints.ts: v4': 1,
    'constraints.ts: prefix - 96': 1,
    'constraints.ts: prefix': 2,
    'constraints.ts: formatBits(addressBits & mask, family)': 1,
    'constraints.ts: MAX_SKIP_CERTS': 1,
    'content.ts: path': 4,
    'content.ts: what': 1,
    'content.ts: MAX_CHALLENGE_PASSWORD_BYTES': 1,
    "content.ts: Object.keys(STRING_TAGS).join(', ')": 1,
    'content.ts: encoding': 1,
    'crl.ts: path': 17,
    'crl.ts: fix': 2,
    'crl.ts: at': 10,
    "crl.ts: Object.keys(REVOCATION_REASONS).join(', ')": 1,
    "crl.ts: reasons.join(', ')": 1,
    'crl.ts: first': 1,
    "crl.ts: indirect ? ', from the same issuer' : ''": 1,
    'crl.ts: oid': 1,
    'crl.ts: freshest': 1,
    "crl.ts: Object.keys(FIELDS).join(', ')": 1,
    'crl.ts: String(rule.critical)': 1,
    'crl.ts: name': 1,
    "crl.ts: rule.critical ? 'always' : 'never'": 1,
    'crl.ts: rule.section': 1,
    'crl.ts: MAX_KEY_IDENTIFIER': 1,
    'crl.ts: flag': 1,
    "crl.ts: ONLY.join(', ')": 1,
    'crl.ts: fields.oid': 1,
    'crl.ts: named[0]': 1,
    'extensions.ts: path': 19,
    'extensions.ts: at': 1,
    'extensions.ts: oid': 1,
    'extensions.ts: constraint?.index ?? 0': 1,
    'extensions.ts: index': 2,
    'extensions.ts: name': 3,
    'extensions.ts: MAX_KEY_IDENTIFIER': 1,
    "extensions.ts: Object.keys(EXTENSION_OIDS).join(', ')": 1,
    "extensions.ts: Object.keys(TLS_FEATURES).join(', ')": 1,
    'extensions.ts: i': 3,
    'extensions.ts: allowed': 1,
    'key-encryption.ts: path': 24,
    'key-encryption.ts: SIGNING_CURVES': 2,
    'key-encryption.ts: curve': 8,
    'key-encryption.ts: outer': 1,
    'key-encryption.ts: label': 1,
    "key-encryption.ts: SHAPES[label]?.name ?? 'a key'": 1,
    'key-encryption.ts: MAX_LINE': 1,
    'key-encryption.ts: described': 1,
    'key-encryption.ts: SUPPORTED_KEYS': 1,
    'key-encryption.ts: OPENSSL_LINE': 1,
    'key-encryption.ts: begins.length': 1,
    'key-encryption.ts: named': 1,
    'key-encryption.ts: reason': 1,
    'key-encryption.ts: REEXPORT': 1,
    'key-encryption.ts: REENCRYPT': 7,
    'key-encryption.ts: cost.oid': 1,
    'key-encryption.ts: cost.name': 1,
    'key.ts: other': 1,
    'key.ts: MIN_RSA_BITS': 1,
    'key.ts: MAX_RSA_BITS': 1,
    "key.ts: CURVES.join(', ')": 1,
    "key.ts: ML_DSA.join(', ')": 1,
    'key.ts: path': 12,
    'key.ts: errorCode(cause)': 4,
    'key.ts: SUPPORTED_KEYS': 3,
    'key.ts: MAX_PASSPHRASE_BYTES': 1,
    'key.ts: named': 2,
    "key.ts: hashAlgorithm ?? 'unknown'": 1,
    "key.ts: mgf1HashAlgorithm ?? 'unknown'": 1,
    "key.ts: saltLength ?? 'unknown'": 1,
    'key.ts: own': 2,
    'key.ts: hash': 2,
    'key.ts: modulusLength': 2,
    'locations.ts: path': 3,
    'locations.ts: at': 2,
    "locations.ts: ACCESS_METHODS.join(', ')": 1,
    "locations.ts: CRL_REASONS.join(', ')": 1,
    'microsoft.ts: path': 4,
    'microsoft.ts: field': 1,
    'names.ts: path': 7,
    'names.ts: der.slice(0, 2)': 1,
    "names.ts: GENERAL_NAME_TYPES.join(', ')": 1,
    "names.ts: kinds.join(', ')": 1,
    'names.ts: at': 7,
    'names.ts: OTHER_NAME_OIDS.permanentIdentifier': 2,
    'names.ts: oid': 1,
    'parsed.ts: field': 1,
    'parsed.ts: time': 6,
    'parsed.ts: described': 1,
    'parsed.ts: fix': 1,
    'parsed.ts: missing': 1,
    'parsed.ts: shape': 1,
    'parsed.ts: path': 12,
    'parsed.ts: MAX_DER_BYTES': 1,
    'parsed.ts: name': 1,
    "parsed.ts: Object.keys(STRING_TAGS).join(', ')": 1,
    "parsed.ts: OTHER_NAME_KINDS.join(', ')": 1,
    "parsed.ts: Object.keys(EXTENSION_FIELDS).join(', ')": 1,
    'policies.ts: path': 3,
    'policies.ts: at': 7,
    'policies.ts: oid': 1,
    'policies.ts: length': 1,
    'policies.ts: MAX_DISPLAY_TEXT': 1,
    'subject.ts: path': 17,
    'subject.ts: der.slice(0, 2)': 2,
    'subject.ts: limits.min': 1,
    'subject.ts: type': 3,
    'subject.ts: length': 1,
    'subject.ts: limits.max': 1,
    "subject.ts: ENCODINGS.join(' or ')": 1,
    'subject.ts: fixed': 1,
    'subject.ts: TYPES_BY_OID.get(type) ?? type': 1,
    "subject.ts: SUBJECT_TYPES.join(', ')": 1,
    "subject.ts: Object.keys(STRING_TAGS).join(', ')": 1,
    'subject.ts: encoding': 1,
    'timestamps.ts: path': 2,
    'timestamps.ts: at': 5,
    "timestamps.ts: Object.keys(TIMESTAMP_ALGORITHMS).join(' or ')": 1,
    'timestamps.ts: octets': 1,
    'timestamps.ts: MAX_TLS_VECTOR': 1,
  };

  test("show a caller's value only through shown() or quoted()", () => {
    const directory = new URL('.', import.meta.url);
    const found: Record<string, number> = {};
    const files = readdirSync(directory).filter(
      (file) => file.endsWith('.ts') && !file.endsWith('.test.ts') && !file.startsWith('test-'),
    );
    for (const file of files.sort()) {
      const text = readFileSync(new URL(file, directory), 'utf8');
      // a refusal's text, and the reasons helpers such as notPem put into one
      for (const start of text.matchAll(/(?:new Refusal|notPem)\(/g)) {
        // the call's arguments, to its closing parenthesis
        let depth = 1;
        let at = start.index + start[0].length;
        const from = at;
        while (depth > 0 && at < text.length) {
          if (text[at] === '(') depth++;
          else if (text[at] === ')') depth--;
          at++;
        }
        for (const [, template = ''] of text.slice(from, at - 1).matchAll(/`((?:[^`\\]|\\.)*)`/gs)) {
          for (const [, expression = ''] of template.matchAll(/\$\{([^}]*)\}/g)) {
            if (/^(shown|quoted|count)\(/.test(expression.trim())) continue;
            const key = `${file}: ${expression.trim()}`;
            found[key] = (found[key] ?? 0) + 1;
          }
        }
      }
    }
    assert.deepEqual(found, KNOWN);
  });
});
