import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { MAX_DER_BYTES, isOneDerElement } from './checks.ts';
import {
  CA_ONLY_EXTENSIONS,
  EXTENSION_OIDS,
  EXTENSION_ORDER,
  EXTENDED_KEY_USAGE_OIDS,
  KEY_USAGES,
  MAX_KEY_IDENTIFIER,
  checkExtension,
  checkExtensions,
  defaultCritical,
  extensionName,
  extensionOid,
  findExtension,
  isCaConstraint,
  orderExtensions,
  type Extension,
  type ExtensionName,
  type ExtensionTarget,
} from './extensions.ts';
import type { ParsedExtension } from './parsed.ts';

const STEP = 'sign certificate';
const CA: Extension = { name: 'basicConstraints', ca: true };

function check(extensions: unknown, target: ExtensionTarget = 'certificate'): void {
  checkExtensions(STEP, 'extensions', extensions, target);
}

function refuses(extensions: unknown, message: RegExp, target: ExtensionTarget = 'certificate'): Refusal {
  let caught: unknown;
  try {
    check(extensions, target);
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Refusal, `expected a refusal matching ${String(message)}, got ${String(caught)}`);
  assert.equal(caught.code, 'INVALID_OPTION');
  assert.equal(caught.step, STEP);
  assert.match(caught.message, message);
  return caught;
}

/** One valid example of every named extension */
const EXAMPLES: Record<ExtensionName, Extension> = {
  subjectAltName: { name: 'subjectAltName', names: [{ type: 'dns', value: 'host01.example.com' }] },
  keyUsage: { name: 'keyUsage', usages: ['digitalSignature'] },
  extendedKeyUsage: { name: 'extendedKeyUsage', usages: ['serverAuth'] },
  basicConstraints: { name: 'basicConstraints', ca: true, pathLength: 0 },
  subjectKeyIdentifier: { name: 'subjectKeyIdentifier', keyIdentifier: '0102ff' },
  authorityKeyIdentifier: { name: 'authorityKeyIdentifier' },
  certificatePolicies: { name: 'certificatePolicies', policies: [{ oid: '2.23.140.1.2.1' }] },
  crlDistributionPoints: {
    name: 'crlDistributionPoints',
    points: [{ fullName: [{ type: 'uri', value: 'http://pki.example.com/ca.crl' }] }],
  },
  authorityInfoAccess: {
    name: 'authorityInfoAccess',
    access: [{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp.example.com' } }],
  },
  tlsFeature: { name: 'tlsFeature', features: ['status_request'] },
  nameConstraints: { name: 'nameConstraints', permitted: [{ type: 'dns', value: 'example.com' }] },
  policyConstraints: { name: 'policyConstraints', requireExplicitPolicy: 0 },
  inhibitAnyPolicy: { name: 'inhibitAnyPolicy', skipCerts: 0 },
  microsoftTemplateInformation: {
    name: 'microsoftTemplateInformation',
    template: '1.3.6.1.4.1.311.21.8.1.2.3',
    majorVersion: 100,
    minorVersion: 4,
  },
  microsoftTemplateName: { name: 'microsoftTemplateName', templateName: 'Machine' },
  microsoftApplicationPolicies: { name: 'microsoftApplicationPolicies', policies: [{ oid: '1.3.6.1.5.5.7.3.2' }] },
  microsoftSid: { name: 'microsoftSid', sid: 'S-1-5-21-1004336348-1177238915-682003330-1105' },
  ocspNoCheck: { name: 'ocspNoCheck' },
  signedCertificateTimestamps: {
    name: 'signedCertificateTimestamps',
    timestamps: [
      { logId: 'ab'.repeat(32), timestamp: '2026-12-17T18:00:00.123Z', algorithm: 'ecdsa', signature: '3003020101' },
    ],
  },
};

const NAMES = Object.keys(EXTENSION_OIDS) as ExtensionName[];

describe('the emails OpenSSL reads as keywords', () => {
  for (const value of ['copy', 'move']) {
    const email = { type: 'email', value } as const;

    test(`'${value}' is refused in a subjectAltName, of a certificate and of a request`, () => {
      const names = [{ type: 'dns', value: 'a.example.com' }, email];
      for (const target of ['certificate', 'request'] as const) {
        const { reason } = refuses([{ name: 'subjectAltName', names }], /keyword/, target);
        assert.equal(
          reason,
          `extensions[0].names[1].value "${value}" is an OpenSSL keyword, not an address; give the email address itself`,
        );
      }
    });

    test(`'${value}' is taken everywhere else OpenSSL writes it as it is`, () => {
      check([
        CA,
        { name: 'nameConstraints', permitted: [email], excluded: [email] },
        { name: 'authorityInfoAccess', access: [{ method: 'ocsp', location: email }] },
        { name: 'crlDistributionPoints', points: [{ fullName: [email], crlIssuer: [email] }] },
      ]);
    });
  }

  test('only an email with exactly that value is one', () => {
    const names = [
      { type: 'dns', value: 'copy' },
      { type: 'uri', value: 'move' },
      { type: 'email', value: 'Copy' },
      { type: 'email', value: 'copy@example.com' },
      // OpenSSL compares the whole value, spaces included
      { type: 'email', value: ' copy' },
      { type: 'email', value: 'copy ' },
      { type: 'email', value: ' move ' },
    ];
    check([{ name: 'subjectAltName', names }]);
  });

  test('another name that is wrong is refused first', () => {
    const names = [
      { type: 'email', value: 'copy' },
      { type: 'dns', value: '' },
    ];
    refuses([{ name: 'subjectAltName', names }], /extensions\[0\]\.names\[1\]\.value must be a non-empty string$/);
  });
});

describe('checkExtensions', () => {
  test('accepts every named extension, with CA-only ones beside basicConstraints ca: true', () => {
    for (const name of NAMES) {
      const extension = EXAMPLES[name];
      const list = CA_ONLY_EXTENSIONS.includes(name) ? [CA, extension] : [extension];
      check(list);
      check(list.map((item) => ({ ...item, critical: true })));
      check(list.map((item) => ({ ...item, critical: false })));
    }
    check(Object.values(EXAMPLES));
  });

  test('refuses anything but a list of extension objects', () => {
    for (const extensions of [undefined, null, {}, 'keyUsage', EXAMPLES.keyUsage]) {
      refuses(extensions, /^sign certificate: extensions must be a list of extensions$/);
    }
    for (const extension of [null, 'keyUsage', 5, undefined]) {
      refuses([extension], /extensions\[0\] must be an object with a name, or an oid and der/);
    }
  });

  test('refuses a field the extension does not take, for every named extension and custom ones', () => {
    for (const name of NAMES) {
      const extension = { ...EXAMPLES[name], extra: 1 };
      const list = CA_ONLY_EXTENSIONS.includes(name) ? [CA, extension] : [extension];
      const at = list.length - 1;
      refuses(list, new RegExp(`extensions\\[${at}\\] has no option "extra"; the options are name, critical`));
    }
    refuses(
      [{ oid: '1.2.3.4', critical: false, der: '0500', name2: 'x' }],
      /extensions\[0\] has no option "name2"; the options are oid, critical, der/,
    );
    // a field of another extension is just as unknown
    refuses([{ name: 'keyUsage', usages: ['digitalSignature'], ca: true }], /has no option "ca"/);
  });

  test('refuses a name it does not write, even one that is an object property', () => {
    for (const name of ['policyMappings', 'toString', 'constructor', 5]) {
      refuses(
        [{ name }],
        /extensions\[0\]\.name .* isn't an extension this version writes; use subjectAltName, .*, or \{ oid, critical, der \}/,
      );
    }
  });

  test('refuses critical that is not true or false', () => {
    for (const critical of ['true', 1, null]) {
      refuses([{ ...EXAMPLES.keyUsage, critical }], /extensions\[0\]\.critical must be true or false/);
      refuses([{ oid: '1.2.3.4', critical, der: '0500' }], /extensions\[0\]\.critical must be true or false/);
    }
    // a custom extension says whether it is critical
    refuses([{ oid: '1.2.3.4', der: '0500' }], /extensions\[0\]\.critical must be true or false/);
  });

  test('keyUsage: every usage once, by name', () => {
    check([{ name: 'keyUsage', usages: [...KEY_USAGES] }]);
    refuses([{ name: 'keyUsage', usages: [] }], /extensions\[0\]\.usages must be a non-empty list/);
    refuses([{ name: 'keyUsage', usages: 'digitalSignature' }], /usages must be a non-empty list/);
    refuses([{ name: 'keyUsage' }], /usages must be a non-empty list/);
    refuses([{ name: 'keyUsage', usages: ['signing'] }], /usages\[0\] "signing" isn't allowed; use digitalSignature,/);
    refuses([{ name: 'keyUsage', usages: [5] }], /usages\[0\] 5 isn't allowed/);
    refuses(
      [{ name: 'keyUsage', usages: ['cRLSign', 'cRLSign'] }],
      /extensions\[0\]\.usages\[1\] "cRLSign" is listed twice/,
    );
  });

  test('extendedKeyUsage: names and object identifiers, each usage once', () => {
    check([{ name: 'extendedKeyUsage', usages: Object.keys(EXTENDED_KEY_USAGE_OIDS) }]);
    check([{ name: 'extendedKeyUsage', usages: ['serverAuth', '1.3.6.1.4.1.311.20.2.2', '1.2.3.4'] }]);
    refuses([{ name: 'extendedKeyUsage', usages: [] }], /usages must be a non-empty list/);
    for (const usage of ['toString', 'ServerAuth', '1.2.x', '3.1']) {
      refuses(
        [{ name: 'extendedKeyUsage', usages: [usage] }],
        new RegExp(
          `usages\\[0\\] "${usage.replace(/\./g, '\\.')}" isn't allowed; use serverAuth, .*, or an object identifier`,
        ),
      );
    }
    refuses(
      [{ name: 'extendedKeyUsage', usages: ['serverAuth', '1.3.6.1.5.5.7.3.1'] }],
      /usages\[1\] "1\.3\.6\.1\.5\.5\.7\.3\.1" is listed twice/,
    );
    refuses([{ name: 'extendedKeyUsage', usages: ['1.2.3', '1.2.3'] }], /"1\.2\.3" is listed twice/);
  });

  test('basicConstraints: ca is required, pathLength only with ca: true', () => {
    check([{ name: 'basicConstraints', ca: false }]);
    check([{ name: 'basicConstraints', ca: true, pathLength: 0 }]);
    check([{ name: 'basicConstraints', ca: true, pathLength: Number.MAX_SAFE_INTEGER }]);
    for (const ca of [undefined, 'true', 1]) {
      refuses([{ name: 'basicConstraints', ca }], /extensions\[0\]\.ca must be true or false/);
    }
    for (const pathLength of [-1, 1.5, 1e21, '1', null]) {
      refuses(
        [{ name: 'basicConstraints', ca: true, pathLength }],
        /extensions\[0\]\.pathLength must be a whole number of 0 or more/,
      );
    }
    refuses(
      [{ name: 'basicConstraints', ca: false, pathLength: 1 }],
      /extensions\[0\]\.pathLength needs ca: true \(RFC 5280 4\.2\.1\.9\)/,
    );
  });

  test('key identifiers: computed when left out, or 1 to 64 bytes in hex', () => {
    for (const name of ['subjectKeyIdentifier', 'authorityKeyIdentifier'] as const) {
      check([{ name }]);
      check([{ name, keyIdentifier: '0102ff' }]);
      check([{ name, keyIdentifier: 'AB'.repeat(MAX_KEY_IDENTIFIER) }]);
      for (const keyIdentifier of ['', '1', 'zz', 'ab'.repeat(65), 5]) {
        refuses(
          [{ name, keyIdentifier }],
          /extensions\[0\]\.keyIdentifier must be 1 to 64 bytes in hex, such as a1b2c3; leave it out to have it computed/,
        );
      }
    }
  });

  test('a CSR can request a subject key identifier, not an authority one, however it is written', () => {
    check([{ name: 'subjectKeyIdentifier' }], 'request');
    check(
      [
        { name: 'tlsFeature', features: ['status_request'] },
        { name: 'certificatePolicies', policies: [{ oid: '1.2.3.4' }] },
      ],
      'request',
    );
    for (const authority of [
      { name: 'authorityKeyIdentifier' },
      { name: 'authorityKeyIdentifier', keyIdentifier: '01' },
      { oid: '2.5.29.35', critical: false, der: '3000' },
    ]) {
      refuses(
        [{ name: 'subjectKeyIdentifier' }, authority],
        /^sign certificate: extensions\[1\] authorityKeyIdentifier names the CA's key, so only a certificate can have it; leave it out of the CSR$/,
        'request',
      );
    }
    check([{ name: 'authorityKeyIdentifier' }], 'certificate');
    check([{ oid: '2.5.29.35', critical: false, der: '3000' }], 'certificate');
    refuses(
      [{ oid: '2.5.29.35', critical: false, der: '3000' }],
      /extensions\[0\] authorityKeyIdentifier names the CA's key/,
      'request',
    );
  });

  test('certificatePolicies, crlDistributionPoints and authorityInfoAccess check their lists', () => {
    refuses([{ name: 'certificatePolicies', policies: [] }], /extensions\[0\]\.policies must be a non-empty list/);
    refuses([{ name: 'crlDistributionPoints', points: [] }], /extensions\[0\]\.points must be a non-empty list/);
    refuses([{ name: 'authorityInfoAccess', access: [] }], /extensions\[0\]\.access must be a non-empty list/);
    refuses([{ name: 'subjectAltName', names: [] }], /extensions\[0\]\.names must be a non-empty list of names/);
  });

  test('TLS features, by name and number', () => {
    check([{ name: 'tlsFeature', features: ['status_request', 17, 65535, 0] }]);
    check([{ name: 'tlsFeature', features: ['status_request_v2'] }]);
    for (const features of [[], ['x'], [65536], [-1], [1.5], ['status_request', 5], 'status_request', ['toString']]) {
      refuses(
        [{ name: 'tlsFeature', features }],
        /extensions\[0\]\.features must be a non-empty list of different features: status_request, status_request_v2, or TLS extension numbers from 0 to 65535/,
      );
    }
  });

  test('policyConstraints: one or both numbers, each from 0 to 255', () => {
    check([CA, { name: 'policyConstraints', inhibitPolicyMapping: 255 }]);
    check([CA, { name: 'policyConstraints', requireExplicitPolicy: 0, inhibitPolicyMapping: 1 }]);
    refuses(
      [CA, { name: 'policyConstraints' }],
      /extensions\[1\] needs requireExplicitPolicy, inhibitPolicyMapping or both \(RFC 5280 4\.2\.1\.11\)/,
    );
    for (const value of [-1, 256, 1.5, '1', 2 ** 80]) {
      refuses(
        [CA, { name: 'policyConstraints', requireExplicitPolicy: value }],
        /extensions\[1\]\.requireExplicitPolicy must be a whole number from 0 to 255/,
      );
      refuses(
        [CA, { name: 'policyConstraints', inhibitPolicyMapping: value }],
        /extensions\[1\]\.inhibitPolicyMapping must be a whole number from 0 to 255/,
      );
      refuses(
        [CA, { name: 'inhibitAnyPolicy', skipCerts: value }],
        /extensions\[1\]\.skipCerts must be a whole number from 0 to 255/,
      );
    }
    refuses([CA, { name: 'inhibitAnyPolicy' }], /skipCerts must be a whole number/);
  });

  test('nameConstraints are checked under the extension path', () => {
    refuses([CA, { name: 'nameConstraints' }], /extensions\[1\] needs permitted, excluded or both/);
    refuses([CA, { name: 'nameConstraints', excluded: [] }], /extensions\[1\]\.excluded must be a non-empty list/);
  });

  test('refuses CA-only extensions outside a CA certificate, and takes them beside ca: true anywhere', () => {
    for (const name of CA_ONLY_EXTENSIONS) {
      const extension = EXAMPLES[name];
      const message = new RegExp(
        `^sign certificate: extensions\\[0\\] is ${name}, which only a CA certificate can have \\(RFC 5280\\); add \\{ name: 'basicConstraints', ca: true \\}, or leave ${name} out$`,
      );
      refuses([extension], message);
      refuses([extension, { name: 'basicConstraints', ca: false }], message);
      refuses([extension], message, 'request');
      check([extension, CA]);
      check([CA, extension]);
      check([extension, CA], 'request');
    }
    // the first CA-only extension is named, wherever it is
    refuses(
      [EXAMPLES.keyUsage, EXAMPLES.inhibitAnyPolicy, EXAMPLES.nameConstraints],
      /extensions\[1\] is inhibitAnyPolicy, which only a CA certificate can have/,
    );
  });

  test('refuses an extension listed twice, named or custom', () => {
    refuses(
      [
        { name: 'keyUsage', usages: ['digitalSignature'] },
        { name: 'keyUsage', usages: ['cRLSign'] },
      ],
      /^sign certificate: extensions\[1\] is extension 2\.5\.29\.15 again; list each extension once$/,
    );
    refuses(
      [EXAMPLES.subjectKeyIdentifier, EXAMPLES.keyUsage, { name: 'subjectKeyIdentifier' }],
      /extensions\[2\] is extension 2\.5\.29\.14 again/,
    );
    refuses(
      [
        { oid: '1.2.3.4', critical: false, der: '0500' },
        { oid: '1.2.3.4', critical: true, der: '0101ff' },
      ],
      /extensions\[1\] is extension 1\.2\.3\.4 again; list each extension once/,
    );
    // a named extension and the same one as given are the same extension twice
    refuses(
      [
        { name: 'keyUsage', usages: ['digitalSignature'] },
        { oid: '2.5.29.15', critical: true, der: '03020780' },
      ],
      /^sign certificate: extensions\[1\] is extension 2\.5\.29\.15 again; list each extension once$/,
    );
  });

  test('takes every named extension as given, the way a parse result gives one', () => {
    for (const [name, oid] of Object.entries(EXTENSION_OIDS)) {
      const extension = { oid, critical: false, der: '0500' };
      check(CA_ONLY_EXTENSIONS.includes(name as ExtensionName) ? [CA, extension] : [extension], 'certificate');
    }
  });

  test('applies the CA-only rule to an extension given under its identifier, both ways', () => {
    for (const name of CA_ONLY_EXTENSIONS) {
      refuses(
        [{ oid: EXTENSION_OIDS[name], critical: true, der: '3000' }],
        new RegExp(
          `^sign certificate: extensions\\[0\\] is ${name}, which only a CA certificate can have \\(RFC 5280\\)`,
        ),
      );
    }
    const constraint = { name: 'nameConstraints', permitted: [{ type: 'dns', value: 'example.com' }] };
    // a basicConstraints given as der counts by its cA, as OpenSSL reads it
    for (const der of ['30030101ff', '3003010101', '30060101ff020100']) {
      check([{ oid: '2.5.29.19', critical: true, der }, constraint]);
    }
    for (const der of ['3000', '3003010100', '3003020100']) {
      refuses(
        [{ oid: '2.5.29.19', critical: true, der }, constraint],
        /extensions\[1\] is nameConstraints, which only a CA/,
      );
    }
    for (const der of ['0500', '30020100', '3004010101ff', '30050101ff0400']) {
      refuses(
        [constraint, { oid: '2.5.29.19', critical: true, der }],
        /^sign certificate: extensions\[1\] is basicConstraints as der that isn't a BasicConstraints, so extensions\[0\] \(nameConstraints, which only a CA certificate can have\) can't be checked; give it as \{ name: 'basicConstraints', ca: true \}$/,
      );
    }
  });

  test('custom extensions: an object identifier and one DER element in hex', () => {
    check([{ oid: '1.2.3.4', critical: false, der: '0500' }]);
    check([{ oid: '1.3.6.1.4.1.311.20.2', critical: true, der: '1e0c0053006d0061007200740043' }]);
    for (const oid of ['anyPolicy', '1', '3.1', '1.40', '1.02', '', 5]) {
      refuses(
        [{ oid, critical: false, der: '0500' }],
        /extensions\[0\]\.oid must be an object identifier in dotted form/,
      );
    }
    for (const der of ['05000500', '0501', '04810100', '']) {
      refuses(
        [{ oid: '1.2.3', critical: false, der }],
        /extensions\[0\]\.der must be one DER element in hex with a minimal tag and length \(the extnValue's content\), such as 0500 for NULL/,
      );
    }
    for (const der of ['zz', '050', 5, undefined]) {
      refuses(
        [{ oid: '1.2.3', critical: false, der }],
        /^sign certificate: extensions\[0\]\.der must be hex in whole bytes: one DER element \(the extnValue's content\), such as 0500 for NULL$/,
      );
    }
  });
});

describe('isOneDerElement: 0.2', () => {
  test('refuses universal tag 0, which is no value', () => {
    for (const hex of ['0000', '2000', '000100']) assert.equal(isOneDerElement(hex), false, hex);
    // the same number in another class is a tag like any other
    assert.equal(isOneDerElement('8000'), true);
    assert.equal(isOneDerElement('4000'), true);
  });

  test(`takes at most ${MAX_DER_BYTES} bytes`, () => {
    const content = MAX_DER_BYTES - 4;
    assert.equal(isOneDerElement(`0482${content.toString(16)}${'00'.repeat(content)}`), true);
    assert.equal(isOneDerElement(`0482${(content + 1).toString(16)}${'00'.repeat(content + 1)}`), false);
  });

  test('reads the header only when the length is beyond the hex', () => {
    // a length of 4 GiB in front of a few bytes: refused at once
    assert.equal(isOneDerElement('0484ffffffff00'), false);
  });
});

describe('checkExtension', () => {
  test('checks one extension alone and returns its object identifier, either way it is given', () => {
    assert.equal(
      checkExtension('sign certificate', 'extensions[0]', { name: 'keyUsage', usages: ['cRLSign'] }),
      '2.5.29.15',
    );
    assert.equal(
      checkExtension('sign certificate', 'extensions[0]', { oid: '2.5.29.15', critical: true, der: '03020102' }),
      '2.5.29.15',
    );
    assert.equal(
      checkExtension('sign certificate', 'extensions[0]', { oid: '1.2.3', critical: false, der: '0500' }),
      '1.2.3',
    );
    // the list's rules aren't its: a CA-only extension alone, an authorityKeyIdentifier for a request
    assert.equal(
      checkExtension('create CSR', 'extensions[0]', {
        name: 'nameConstraints',
        permitted: [{ type: 'dns', value: 'a.example' }],
      }),
      '2.5.29.30',
    );
    assert.equal(
      checkExtension('create CSR', 'extensions[0]', { name: 'authorityKeyIdentifier', keyIdentifier: '01' }),
      '2.5.29.35',
    );
    assert.throws(
      () => checkExtension('sign certificate', 'extensions[3]', { name: 'keyUsage', usages: [] }),
      (error: unknown) =>
        error instanceof Refusal && error.message === 'sign certificate: extensions[3].usages must be a non-empty list',
    );
  });
});

describe('looking an extension up, either way it is given', () => {
  const raw: Extension = { oid: '2.5.29.19', critical: true, der: '30030101ff' };
  test('extensionName and extensionOid', () => {
    assert.equal(extensionName({ name: 'keyUsage', usages: ['cRLSign'] }), 'keyUsage');
    assert.equal(extensionName(raw), 'basicConstraints');
    assert.equal(extensionName({ oid: '1.2.3', critical: false, der: '0500' }), undefined);
    assert.equal(extensionOid({ name: 'keyUsage', usages: ['cRLSign'] }), '2.5.29.15');
    assert.equal(extensionOid(raw), '2.5.29.19');
  });

  test('findExtension finds the first, by name or under its identifier', () => {
    const extensions: Extension[] = [{ oid: '1.2.3', critical: false, der: '0500' }, raw, CA];
    assert.deepEqual(findExtension(extensions, 'basicConstraints'), { extension: raw, index: 1 });
    assert.equal(findExtension(extensions, 'keyUsage'), undefined);
  });

  test('all three take the extensions of a parse result as they are', () => {
    // a TeletexString is one of the values signing's own types don't have
    const name: ParsedExtension = {
      name: 'subjectAltName',
      critical: false,
      names: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'a', encoding: 'teletex' }]] }],
    };
    const parsed: ParsedExtension[] = [name, { oid: '2.5.29.19', critical: true, der: '30030101ff' }];
    const found: ParsedExtension | undefined = findExtension(parsed, 'basicConstraints')?.extension;
    assert.equal(found, parsed[1]);
    assert.deepEqual(parsed.map(extensionName), ['subjectAltName', 'basicConstraints']);
    assert.deepEqual(parsed.map(extensionOid), ['2.5.29.17', '2.5.29.19']);
  });

  test('isCaConstraint reads cA as OpenSSL does', () => {
    assert.equal(isCaConstraint(CA), true);
    assert.equal(isCaConstraint({ name: 'basicConstraints', ca: false }), false);
    assert.equal(isCaConstraint(raw), true);
    assert.equal(isCaConstraint({ ...raw, der: '3003010101' }), true);
    assert.equal(isCaConstraint({ ...raw, der: '30060101ff020103' }), true);
    assert.equal(isCaConstraint({ ...raw, der: '3000' }), false);
    assert.equal(isCaConstraint({ ...raw, der: '3003020100' }), false);
    for (const der of ['0500', '3001', '30030102ff', '3002020', '30040101ff00', '3003020000'.slice(0, 6), '310101ff']) {
      assert.equal(isCaConstraint({ ...raw, der }), undefined, der);
    }
    assert.equal(isCaConstraint({ name: 'keyUsage', usages: ['cRLSign'] }), undefined);
    // a pathLenConstraint with no content octets, or a length in the long form, isn't one isCaConstraint reads
    assert.equal(isCaConstraint({ ...raw, der: '30050101ff0200' }), undefined);
    assert.equal(isCaConstraint({ ...raw, der: '30060101ff028101' }), undefined);
  });
});

describe('isOneDerElement', () => {
  test('takes one element with a minimal length, in short or long form', () => {
    assert.equal(isOneDerElement('0500'), true);
    assert.equal(isOneDerElement('0C0568656C6C6F'), true);
    assert.equal(isOneDerElement(`047f${'00'.repeat(127)}`), true);
    assert.equal(isOneDerElement(`048180${'00'.repeat(128)}`), true);
    assert.equal(isOneDerElement(`0481ff${'00'.repeat(255)}`), true);
    assert.equal(isOneDerElement(`04820100${'00'.repeat(256)}`), true);
  });

  test('refuses a length that is not minimal, indefinite or too long to read', () => {
    // the long form below 128, and a leading zero octet
    assert.equal(isOneDerElement('04810100'), false);
    assert.equal(isOneDerElement(`04817f${'00'.repeat(127)}`), false);
    assert.equal(isOneDerElement(`04820080${'00'.repeat(128)}`), false);
    assert.equal(isOneDerElement(`048200ff${'00'.repeat(255)}`), false);
    // indefinite length, and more than 4 length octets
    assert.equal(isOneDerElement('308005000000'), false);
    assert.equal(isOneDerElement('04850000000001ff'), false);
    // length octets missing
    assert.equal(isOneDerElement('05'), false);
    assert.equal(isOneDerElement('0482'), false);
  });

  test('refuses trailing bytes, missing content and text that is not hex', () => {
    assert.equal(isOneDerElement('05000500'), false);
    assert.equal(isOneDerElement('050000'), false);
    assert.equal(isOneDerElement('0501'), false);
    assert.equal(isOneDerElement('0c0568656c6c'), false);
    assert.equal(isOneDerElement(''), false);
    assert.equal(isOneDerElement('050'), false);
    assert.equal(isOneDerElement('zz00'), false);
    // a length larger than the content, refused without reading it all
    assert.equal(isOneDerElement(`0483500000${'00'.repeat(4096)}`), false);
  });

  test('takes high tag numbers from 31 up to 31 bits, written minimally', () => {
    assert.equal(isOneDerElement('1f1f00'), true);
    assert.equal(isOneDerElement('1f7f00'), true);
    assert.equal(isOneDerElement('1f810000'), true);
    assert.equal(isOneDerElement('3f2003010203'), true);
    assert.equal(isOneDerElement('1f87ffffff7f00'), true);
    // a leading zero, a number below 31, more than 31 bits, and a tag cut short
    for (const der of ['1f801f00', '1f0000', '1f1e00', '1f888080800000', '1f', '1f87']) {
      assert.equal(isOneDerElement(der), false, der);
    }
  });
});

describe('orderExtensions: a named extension given under its identifier', () => {
  test("takes its name's place", () => {
    const extensions: Extension[] = [
      { name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] },
      { oid: '1.2.3', critical: false, der: '0500' },
      { oid: '2.5.29.15', critical: true, der: '03020780' },
    ];
    assert.deepEqual(
      orderExtensions(extensions, 'recommended').map(({ index }) => index),
      [2, 0, 1],
    );
  });
});

describe('orderExtensions', () => {
  const custom = (oid: string): Extension => ({ oid, critical: false, der: '0500' });

  test('recommended sorts by EXTENSION_ORDER, with custom ones last in the order given', () => {
    const extensions: Extension[] = [
      custom('1.2.3.4'),
      { name: 'tlsFeature', features: ['status_request'] },
      { name: 'keyUsage', usages: ['digitalSignature'] },
      custom('1.2.3.5'),
      { name: 'subjectKeyIdentifier' },
      { name: 'authorityKeyIdentifier' },
    ];
    const ordered = orderExtensions(extensions, 'recommended');
    assert.deepEqual(
      ordered.map(({ index }) => index),
      [4, 5, 2, 1, 0, 3],
    );
    for (const { extension, index } of ordered) assert.equal(extension, extensions[index]);
    assert.equal(extensions[0], ordered[4]!.extension, 'the list given is not changed');
    assert.deepEqual(
      extensions.map((extension) => ('name' in extension ? extension.name : extension.oid)),
      ['1.2.3.4', 'tlsFeature', 'keyUsage', '1.2.3.5', 'subjectKeyIdentifier', 'authorityKeyIdentifier'],
    );
  });

  test('recommended puts every named extension in its place, however they are given', () => {
    const named = Object.keys(EXTENSION_OIDS).map((name) => ({ name }) as Extension);
    for (const given of [named, [...named].reverse()]) {
      const ordered = orderExtensions(given, 'recommended').map(
        ({ extension }) => (extension as { name: string }).name,
      );
      assert.deepEqual(ordered, [...EXTENSION_ORDER]);
    }
  });

  test('EXTENSION_ORDER places each named extension once', () => {
    assert.equal(new Set(EXTENSION_ORDER).size, EXTENSION_ORDER.length);
    assert.deepEqual([...EXTENSION_ORDER].sort(), Object.keys(EXTENSION_OIDS).sort());
  });

  test('is stable for extensions of the same rank', () => {
    const extensions: Extension[] = [
      { name: 'keyUsage', usages: ['cRLSign'] },
      { name: 'subjectKeyIdentifier' },
      { name: 'keyUsage', usages: ['digitalSignature'] },
      custom('1.2.3'),
      custom('1.2.2'),
    ];
    assert.deepEqual(
      orderExtensions(extensions, 'recommended').map(({ index }) => index),
      [1, 0, 2, 3, 4],
    );
  });

  test('asGiven keeps the order given, including authorityKeyIdentifier before subjectKeyIdentifier', () => {
    const extensions: Extension[] = [
      custom('1.2.3.4'),
      { name: 'authorityKeyIdentifier' },
      { name: 'subjectKeyIdentifier' },
      { name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] },
      { name: 'basicConstraints', ca: false },
    ];
    const ordered = orderExtensions(extensions, 'asGiven');
    assert.deepEqual(
      ordered.map(({ index }) => index),
      [0, 1, 2, 3, 4],
    );
    for (const { extension, index } of ordered) assert.equal(extension, extensions[index]);
    assert.deepEqual(orderExtensions([], 'asGiven'), []);
    assert.deepEqual(orderExtensions([], 'recommended'), []);
  });
});

describe('defaultCritical', () => {
  const cn = [[{ type: 'commonName' as const, value: 'x' }]];

  test('subjectAltName is critical only when the subject is empty', () => {
    const san = EXAMPLES.subjectAltName as Exclude<Extension, { oid: string }>;
    assert.equal(defaultCritical(san, []), true);
    assert.equal(defaultCritical(san, cn), false);
  });

  test('basicConstraints is critical when ca is true', () => {
    assert.equal(defaultCritical({ name: 'basicConstraints', ca: true }, cn), true);
    assert.equal(defaultCritical({ name: 'basicConstraints', ca: true, pathLength: 0 }, []), true);
    assert.equal(defaultCritical({ name: 'basicConstraints', ca: false }, cn), false);
  });

  test('keyUsage and the CA constraints always, every other named extension never', () => {
    const always = ['keyUsage', 'nameConstraints', 'policyConstraints', 'inhibitAnyPolicy'];
    for (const name of NAMES) {
      if (name === 'subjectAltName' || name === 'basicConstraints') continue;
      const extension = EXAMPLES[name] as Exclude<Extension, { oid: string }>;
      for (const subject of [[], cn]) {
        assert.equal(defaultCritical(extension, subject), always.includes(name), name);
      }
    }
  });
});
