import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { checkContent, type CertificateContent } from './content.ts';
import { checkExtension, checkExtensions } from './extensions.ts';
import { ACCESS_METHOD_OIDS } from './locations.ts';
import { OTHER_NAME_OIDS } from './names.ts';
import { POLICY_QUALIFIER_OIDS } from './policies.ts';
import { STRING_TAGS } from './subject.ts';
import {
  CSR_ATTRIBUTE_OIDS,
  csrOptionsFrom,
  rawStandIn,
  signOptionsFrom,
  signingAttribute,
  signingExtension,
  withRawStandIns,
  type ParsedCertificate,
  type ParsedCsr,
  type NamedExtension,
  type ParsedExtension,
  type ParsedGeneralName,
} from './parsed.ts';

/** Changes every object and list in `item`, so a parse result that shares one with it changes too */
function changeEverything(item: unknown): void {
  if (typeof item !== 'object' || item === null) return;
  const values = Object.values(item);
  if (Array.isArray(item)) item.push('changed');
  else (item as Record<string, unknown>).changed = true;
  values.forEach(changeEverything);
}

const SPKI =
  '3059301306072a8648ce3d020106082a8648ce3d0301070342000495cb447d81da080e828a848d4ab9e01a40656d779347a3a69443d8cdd53cc812d407028569110cb9f086b38b85ca495d559f57008baecc7e8548d97abc2e0efd';

// the certificate template information a template adds, version 100.4
const TEMPLATE = {
  name: 'microsoftTemplateInformation',
  critical: false,
  template: '1.3.6.1.4.1.311.21.8.1.2.3',
  majorVersion: 100,
  minorVersion: 4,
} as const;

// clientAuth, serverAuth
const APPLICATION_POLICIES = {
  name: 'microsoftApplicationPolicies',
  critical: false,
  policies: [{ oid: '1.3.6.1.5.5.7.3.2' }, { oid: '1.3.6.1.5.5.7.3.1' }],
} satisfies ParsedExtension;

const CDP_URI = 'ldap:///CN=Example%20Issuing%20CA,CN=ca01,CN=CDP,CN=Public%20Key%20Services,DC=example,DC=com';
const AIA_URI = 'ldap:///CN=Example%20Issuing%20CA,CN=AIA,CN=Public%20Key%20Services,DC=example,DC=com';

/**
 * A computer certificate as AD CS issues it: PrintableString where it can, a UPN
 * ending in $ before the DNS name, a critical subjectAltName on a named subject, and Microsoft's extensions for its template.
 * The serial, keys and identifiers are illustrative.
 */
const COMPUTER: ParsedCertificate = {
  subject: [[{ type: 'commonName', value: 'ws01.example.com', encoding: 'printable' }]],
  validity: { notBefore: '2026-12-24T15:00:00Z', notAfter: '2027-12-24T15:00:00Z' },
  extensions: [
    TEMPLATE,
    { name: 'extendedKeyUsage', critical: false, usages: ['clientAuth', 'serverAuth'] },
    { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
    APPLICATION_POLICIES,
    {
      name: 'subjectAltName',
      critical: true,
      names: [
        { type: 'otherName', oid: OTHER_NAME_OIDS.userPrincipalName, value: { utf8: 'WS01$@example.com' } },
        { type: 'dns', value: 'ws01.example.com' },
      ],
    },
    { name: 'subjectKeyIdentifier', critical: false, keyIdentifier: '5e0f6a1b2c3d4e5f60718293a4b5c6d7e8f90a1b' },
    { name: 'authorityKeyIdentifier', critical: false, keyIdentifier: '0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3' },
    {
      name: 'crlDistributionPoints',
      critical: false,
      points: [{ fullName: [{ type: 'uri', value: CDP_URI }] }],
    },
    {
      name: 'authorityInfoAccess',
      critical: false,
      access: [{ method: 'caIssuers', location: { type: 'uri', value: AIA_URI } }],
    },
  ],
  ordering: 'asGiven',
  version: 3,
  serialNumber: '1a000000046b1c5e7f8a9b0c2d000000000004',
  signatureAlgorithm: { scheme: 'pkcs1', hash: 'sha256' },
  issuer: [
    [{ type: 'domainComponent', value: 'com', encoding: 'ia5' }],
    [{ type: 'domainComponent', value: 'example', encoding: 'ia5' }],
    [{ type: 'commonName', value: 'Example Issuing CA', encoding: 'printable' }],
  ],
  publicKey: { algorithm: 'EC', curve: 'P-256', der: SPKI },
};

/** The options that sign it again: everything but what the issuer and the serial decide (the CA's key identifier too) */
const COMPUTER_OPTIONS: Required<Pick<CertificateContent, 'subject' | 'validity' | 'extensions' | 'ordering'>> = {
  subject: [[{ type: 'commonName', value: 'ws01.example.com', encoding: 'printable' }]],
  validity: { notBefore: '2026-12-24T15:00:00Z', notAfter: '2027-12-24T15:00:00Z' },
  extensions: [
    TEMPLATE,
    { name: 'extendedKeyUsage', critical: false, usages: ['clientAuth', 'serverAuth'] },
    { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
    APPLICATION_POLICIES,
    {
      name: 'subjectAltName',
      critical: true,
      names: [
        { type: 'otherName', oid: '1.3.6.1.4.1.311.20.2.3', value: { utf8: 'WS01$@example.com' } },
        { type: 'dns', value: 'ws01.example.com' },
      ],
    },
    { name: 'subjectKeyIdentifier', critical: false, keyIdentifier: '5e0f6a1b2c3d4e5f60718293a4b5c6d7e8f90a1b' },
    { name: 'authorityKeyIdentifier', critical: false },
    { name: 'crlDistributionPoints', critical: false, points: [{ fullName: [{ type: 'uri', value: CDP_URI }] }] },
    {
      name: 'authorityInfoAccess',
      critical: false,
      access: [{ method: 'caIssuers', location: { type: 'uri', value: AIA_URI } }],
    },
  ],
  ordering: 'asGiven',
};

/** The request a computer sends for it, as certreq writes one: Windows' own attributes stay as they are */
const COMPUTER_CSR: ParsedCsr = {
  subject: [[{ type: 'commonName', value: 'ws01.example.com', encoding: 'utf8' }]],
  requestedExtensions: [
    { name: 'microsoftTemplateName', critical: false, templateName: 'Machine', encoding: 'bmp' },
    { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'ws01.example.com' }] },
    { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
  ],
  requestedExtensionsFrom: 'pkcs9',
  attributes: {
    other: [
      { oid: '1.3.6.1.4.1.311.13.2.3', values: ['160c31302e302e32363130302e32'] },
      { oid: '1.3.6.1.4.1.311.21.20', values: ['300f020105060a2b0601040182370d020203'] },
    ],
  },
  ordering: 'asGiven',
  version: 1,
  publicKey: { algorithm: 'EC', curve: 'P-256', der: SPKI },
  signatureAlgorithm: { scheme: 'ecdsa', hash: 'sha256' },
};

/** A deep, frozen copy, so a test fails if the function under test changes its input */
function frozen<T>(value: T): T {
  const copy = structuredClone(value);
  const freeze = (item: unknown): void => {
    if (typeof item !== 'object' || item === null) return;
    Object.values(item).forEach(freeze);
    Object.freeze(item);
  };
  freeze(copy);
  return copy;
}

describe('signOptionsFrom', () => {
  test('gives the options that sign the AD CS computer certificate again', () => {
    const options = signOptionsFrom(frozen(COMPUTER));
    assert.deepEqual(options, COMPUTER_OPTIONS);
    // and signing takes them as they are
    checkContent('sign certificate', options, 'certificate');
  });

  test('never shares objects with the parse result', () => {
    const parsed = structuredClone(COMPUTER);
    const before = structuredClone(parsed);
    changeEverything(signOptionsFrom(parsed));
    assert.deepEqual(parsed, before);
  });

  test('takes versions 1 and 2, which sign again as version 3', () => {
    for (const version of [1, 2]) assert.deepEqual(signOptionsFrom({ ...COMPUTER, version }), COMPUTER_OPTIONS);
  });

  test('refuses what it would otherwise drop', () => {
    const refused = (changes: Record<string, unknown>, message: RegExp) => {
      assert.throws(
        () => signOptionsFrom({ ...COMPUTER, ...changes }),
        (error: unknown) => error instanceof Refusal && message.test(error.message),
      );
    };
    refused({ issuerUniqueId: '810100' }, /^convert parse result: issuerUniqueId can't be signed again/);
    for (const version of [0, 4, 3.5, '3']) refused({ version }, /can't be signed again: the signers write version 3/);
    refused(
      { validity: { ...COMPUTER.validity, notBeforeDer: '170b323631323137313830305a' } },
      /^convert parse result: validity\.notBefore is written in a form signing doesn't write/,
    );
    const point = { fullName: [{ type: 'uri', value: 'http://a.example/c.crl' }], distributionPoint: 'x' };
    refused(
      { extensions: [{ name: 'crlDistributionPoints', critical: false, points: [point] }] },
      /^convert parse result: extensions\[0\]\.points\[0\] has no field "distributionPoint"; the fields are fullName, reasons, crlIssuer$/,
    );
    refused(
      { extensions: [{ name: 'authorityInfoAccess', critical: false, access: [{ method: '1.2.3' }] }] },
      /^convert parse result: extensions\[0\]\.access\[0\]\.location must be a plain object$/,
    );
    // a field a typed extension doesn't have is refused, never dropped
    const extra: Record<string, unknown>[] = [
      { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'a.example' }], extra: 1 },
      { name: 'authorityKeyIdentifier', critical: false, keyIdentifier: 'aa', issuer: [], serialNumber: '01' },
      { name: 'nameConstraints', critical: true, permitted: [{ type: 'dns', value: 'a' }], extra: 1 },
      { name: 'keyUsage', critical: true, usages: ['cRLSign'], extra: 1 },
    ];
    for (const extension of extra) {
      refused(
        { extensions: [extension] },
        /^convert parse result: extensions\[0\] has no field "(extra|issuer)"; the fields are name, critical, /,
      );
    }
    refused(
      { extensions: [{ name: 'certificateIssuer', critical: true, names: [] }] },
      /^convert parse result: extensions\[0\]\.name "certificateIssuer" isn't an extension a parse result names; use subjectAltName, /,
    );
    refused(
      {
        extensions: [{ name: 'nameConstraints', critical: true, permitted: [{ type: 'dns', value: 'a', minimum: 0 }] }],
      },
      /^convert parse result: extensions\[0\]\.permitted\[0\] has no field "minimum"; the fields are type, value$/,
    );
    refused(
      { subject: [[{ type: 'commonName', value: 'a', encoding: 'utf8', der: '0c0162' }]] },
      /subject\[0\]\[0\] has der and a value or encoding; a parse result gives one of them, so remove one$/,
    );
    refused(
      { versionDer: '0100000000000000', version: undefined },
      /^convert parse result: version 0x0100000000000000 \(as DER\) can't be signed again/,
    );
    refused(
      { validity: { notAfter: COMPUTER.validity.notAfter, notBeforeDer: '170d32363133303130303030303030' } },
      /validity\.notBeforeDer/,
    );
    refused(
      { validity: { notAfter: COMPUTER.validity.notAfter } },
      /^convert parse result: validity\.notBefore is missing; give the time to sign with$/,
    );
    for (const field of ['subject', 'validity', 'extensions']) {
      refused(
        { [field]: undefined },
        new RegExp(
          `^convert parse result: parse result has no ${field}; give a ParsedCertificate as a reader returns it$`,
        ),
      );
    }
    // raw bytes OpenSSL reads but signing can't write: not one element, BER, over the cap
    const notSignable = ['68656c6c6f', '', '0000', '30003000', '308103820161', `0483010000${'00'.repeat(65536)}`];
    for (const der of notSignable) {
      refused(
        { extensions: [{ oid: '1.2.3.4', critical: false, der }] },
        /^convert parse result: extensions\[0\]\.der isn't one DER element of at most 65536 bytes, which signing writes \(OpenSSL reads such bytes, so a parse result can hold them\); remove it from the parse result to sign without it$/,
      );
    }
    refused(
      { extensions: [{ name: 'subjectAltName', critical: false, names: [{ type: 'raw', der: '82810161' }] }] },
      /extensions\[0\]\.names\[0\]\.der isn't one DER element/,
    );
    refused(
      {
        extensions: [
          {
            name: 'subjectAltName',
            critical: false,
            names: [{ type: 'otherName', oid: '1.2.3', value: { der: '0c' } }],
          },
        ],
      },
      /extensions\[0\]\.names\[0\]\.value\.der isn't one DER element/,
    );
    refused(
      { subject: [[{ type: 'commonName', der: '2c800c01610000' }]] },
      /subject\[0\]\[0\]\.der isn't one DER element/,
    );
    refused(
      { extensions: [{ oid: '1.2.3', critical: false, der: '0500', name: undefined, extra: 1 }] },
      /^convert parse result: extensions\[0\] has no field "name"/,
    );
    // every typed extension's fields, and an access description's
    const extraField: Record<string, unknown>[] = [
      { name: 'keyUsage', critical: true, usages: ['cRLSign'] },
      { name: 'extendedKeyUsage', critical: false, usages: ['serverAuth'] },
      { name: 'basicConstraints', critical: true, ca: true },
      { name: 'subjectKeyIdentifier', critical: false, keyIdentifier: 'aa' },
      { name: 'certificatePolicies', critical: false, policies: [{ oid: '1.2.3' }] },
      { name: 'crlDistributionPoints', critical: false, points: [] },
      { name: 'authorityInfoAccess', critical: false, access: [] },
      { name: 'tlsFeature', critical: false, features: ['status_request'] },
      { name: 'nameConstraints', critical: true, permitted: [] },
      { name: 'policyConstraints', critical: true, requireExplicitPolicy: 0 },
      { name: 'inhibitAnyPolicy', critical: true, skipCerts: 0 },
    ];
    for (const extension of extraField) {
      refused({ extensions: [{ ...extension, foo: 1 }] }, /^convert parse result: extensions\[0\] has no field "foo"/);
    }
    refused(
      {
        extensions: [
          {
            name: 'authorityInfoAccess',
            critical: false,
            access: [{ method: 'ocsp', location: { type: 'uri', value: 'http://a/' }, foo: 1 }],
          },
        ],
      },
      /^convert parse result: extensions\[0\]\.access\[0\] has no field "foo"; the fields are method, location$/,
    );
    // names: each form's own fields, an otherName's one kind and its oid
    const san = (name: Record<string, unknown>) => ({
      extensions: [{ name: 'subjectAltName', critical: false, names: [name] }],
    });
    refused(
      san({ type: 'raw', der: '820161', value: 'a' }),
      /names\[0\] has no field "value"; the fields are type, der$/,
    );
    refused(
      san({ type: 'dirName', value: [], der: '00' }),
      /names\[0\] has no field "der"; the fields are type, value$/,
    );
    refused(
      san({ type: 'dirName', value: [], oid: '1.2.3' }),
      /names\[0\] has no field "oid"; the fields are type, value$/,
    );
    refused(san({ type: 'dns', value: 'a', der: '00' }), /names\[0\] has no field "der"/);
    refused(
      san({ type: 'otherName', oid: '1.2.3', value: { der: '0c0161', utf8: 'a' } }),
      /names\[0\]\.value must hold exactly one of utf8, ia5, /,
    );
    refused(san({ type: 'otherName', oid: '1.2.3', value: { foo: 'a' } }), /names\[0\]\.value has no field "foo"/);
    refused(
      san({ type: 'otherName', value: { der: '0c0161' } }),
      /^convert parse result: extensions\[0\]\.names\[0\]\.oid must be an object identifier$/,
    );
    // types a parse result never has
    refused(
      { validity: { notBefore: 5, notAfter: COMPUTER.validity.notAfter } },
      /^convert parse result: validity\.notBefore must be a time such as 2026-12-17T18:00:00Z$/,
    );
    refused(
      { extensions: [{ oid: '1.2.3', der: '0500' }] },
      /^convert parse result: extensions\[0\]\.critical must be true or false$/,
    );
    refused(
      { extensions: [{ oid: 5, critical: false, der: '0500' }] },
      /^convert parse result: extensions\[0\]\.oid must be an object identifier$/,
    );
    refused(
      { extensions: [{ name: 'keyUsage', usages: ['cRLSign'] }] },
      /^convert parse result: extensions\[0\]\.critical must be true or false$/,
    );
    refused(
      { version: 3, versionDer: '02' },
      /^convert parse result: parse result has version and versionDer; a reader gives one of them, so remove one$/,
    );
    // der beside an encoding alone is refused too
    refused(
      { subject: [[{ type: 'commonName', encoding: 'utf8', der: '0c0162' }]] },
      /has der and a value or encoding/,
    );
  });

  test('takes an attribute whose der is there but undefined as text', () => {
    const options = signOptionsFrom({
      ...COMPUTER,
      subject: [[{ type: 'commonName', value: 'a', encoding: 'utf8', der: undefined }]],
    });
    assert.deepEqual(options.subject, [[{ type: 'commonName', value: 'a', encoding: 'utf8' }]]);
  });

  test('gives every attribute of one type in another string type than its first as der, in subject and names', () => {
    // node-openssl-cert3 writes one string type per attribute type, so the first signable one sets it
    const printable = { type: 'organizationName', value: 'Ex', encoding: 'printable' } as const;
    const utf8 = { type: '2.5.4.10', value: 'Ex', encoding: 'utf8' } as const;
    const options = signOptionsFrom({
      ...COMPUTER,
      subject: [
        // a value signing can't take as text doesn't set it
        [{ type: 'organizationName', value: 'a'.repeat(65), encoding: 'utf8' }],
        [printable],
        [utf8],
        [{ type: 'commonName', value: 'a', encoding: 'utf8' }],
      ],
      extensions: [
        {
          name: 'subjectAltName',
          critical: false,
          names: [
            { type: 'dirName', value: [[utf8], [printable], [{ type: 'commonName', value: 'b', encoding: 'ia5' }]] },
          ],
        },
      ],
    });
    assert.deepEqual(options.subject, [
      [{ type: 'organizationName', der: `0c41${'61'.repeat(65)}` }],
      [printable],
      [{ type: '2.5.4.10', der: '0c024578' }],
      [{ type: 'commonName', value: 'a', encoding: 'utf8' }],
    ]);
    assert.deepEqual(options.extensions, [
      {
        name: 'subjectAltName',
        critical: false,
        names: [
          {
            type: 'dirName',
            value: [[{ type: '2.5.4.10', der: '0c024578' }], [printable], [{ type: 'commonName', der: '160162' }]],
          },
        ],
      },
    ]);
  });

  test('turns a value signing would refuse or cannot write as text into der', () => {
    const parsed: ParsedCertificate = {
      ...COMPUTER,
      subject: [
        // a country as UTF8String, which signing writes only as PrintableString
        [{ type: 'countryName', value: 'US', encoding: 'utf8' }],
        [{ type: 'organizationName', value: '\u00e9cole', encoding: 'teletex' }],
        [{ type: 'organizationalUnitName', value: 'IT', encoding: 'bmp' }],
        [{ type: '2.5.4.99', value: '123', encoding: 'numeric' }],
        [{ type: 'localityName', value: 'A', encoding: 'universal' }],
        // longer than signing allows a commonName
        [{ type: 'commonName', value: 'a'.repeat(65), encoding: 'utf8' }],
        // a control character, and a value that isn't a string
        [{ type: 'title', value: 'a\tb', encoding: 'printable' }],
        [{ type: '1.2.3.4', der: '3003010100' }],
        // a type outside SUBJECT_OIDS: OpenSSL's string table makes friendlyName a BMPString
        [{ type: '1.2.840.113549.1.9.20', value: 'x', encoding: 'utf8' }],
        // a multi-valued RDN keeps its order and each value's own form
        [
          { type: 'commonName', value: 'a', encoding: 'utf8' },
          { type: 'UID', value: 'b', encoding: 'teletex' },
        ],
      ],
    };
    const { subject } = signOptionsFrom(frozen(parsed));
    assert.deepEqual(subject, [
      [{ type: 'countryName', der: '0c025553' }],
      [{ type: 'organizationName', der: '1405e9636f6c65' }],
      [{ type: 'organizationalUnitName', der: '1e0400490054' }],
      [{ type: '2.5.4.99', der: '1203313233' }],
      [{ type: 'localityName', der: '1c0400000041' }],
      [{ type: 'commonName', der: `0c41${'61'.repeat(65)}` }],
      [{ type: 'title', der: '1303610962' }],
      [{ type: '1.2.3.4', der: '3003010100' }],
      [{ type: '1.2.840.113549.1.9.20', der: '0c0178' }],
      [
        { type: 'commonName', value: 'a', encoding: 'utf8' },
        { type: 'UID', der: '140162' },
      ],
    ]);
    checkContent('sign certificate', { subject, validity: parsed.validity }, 'certificate');
  });

  test('makes directory names signable wherever they are, and passes raw parts through', () => {
    const dirName = [[{ type: 'commonName', value: 'x', encoding: 'bmp' as const }]];
    const signable = [[{ type: 'commonName', der: '1e020078' }]];
    const extensions: ParsedExtension[] = [
      { name: 'basicConstraints', critical: true, ca: true, pathLength: 0 },
      {
        name: 'subjectAltName',
        critical: false,
        names: [
          { type: 'dirName', value: dirName },
          { type: 'raw', der: 'a506a1040c026162' },
          { type: 'otherName', oid: '1.2.3', value: { der: '30080c03616263020101' } },
        ],
      },
      {
        name: 'crlDistributionPoints',
        critical: false,
        points: [
          { fullName: [{ type: 'dirName', value: dirName }], reasons: ['keyCompromise'] },
          { crlIssuer: [{ type: 'dirName', value: dirName }] },
        ],
      },
      {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: '1.2.3', location: { type: 'dirName', value: dirName } }],
      },
      {
        name: 'nameConstraints',
        critical: true,
        permitted: [{ type: 'dirName', value: dirName }],
        excluded: [{ type: 'dns', value: 'bad.example.com' }],
      },
      { name: 'nameConstraints', critical: true, excluded: [{ type: 'dirName', value: dirName }] },
      // a known extension whose typed form wouldn't sign back the same
      { oid: '2.5.29.32', critical: false, der: '300d300b06096086480186fd6c0102' },
    ];
    const signed = frozen(extensions).map((extension, i) => signingExtension(extension, `extensions[${i}]`));
    assert.deepEqual(signed, [
      { name: 'basicConstraints', critical: true, ca: true, pathLength: 0 },
      {
        name: 'subjectAltName',
        critical: false,
        names: [
          { type: 'dirName', value: signable },
          { type: 'raw', der: 'a506a1040c026162' },
          { type: 'otherName', oid: '1.2.3', value: { der: '30080c03616263020101' } },
        ],
      },
      {
        name: 'crlDistributionPoints',
        critical: false,
        points: [
          { fullName: [{ type: 'dirName', value: signable }], reasons: ['keyCompromise'] },
          { crlIssuer: [{ type: 'dirName', value: signable }] },
        ],
      },
      {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: '1.2.3', location: { type: 'dirName', value: signable } }],
      },
      {
        name: 'nameConstraints',
        critical: true,
        permitted: [{ type: 'dirName', value: signable }],
        excluded: [{ type: 'dns', value: 'bad.example.com' }],
      },
      { name: 'nameConstraints', critical: true, excluded: [{ type: 'dirName', value: signable }] },
      { oid: '2.5.29.32', critical: false, der: '300d300b06096086480186fd6c0102' },
    ]);
    // none of it is shared with the parse result
    const copy = structuredClone(extensions);
    changeEverything(extensions.map((extension, i) => signingExtension(extension, `extensions[${i}]`)));
    assert.deepEqual(extensions, copy);
    // signing takes each of them: in two lists, as nameConstraints is there twice to show both of its lists
    checkExtensions('sign certificate', 'extensions', signed.slice(0, 5), 'certificate');
    checkExtensions('sign certificate', 'extensions', [signed[0], ...signed.slice(5)], 'certificate');
  });

  test('copies the extensions without subjects as they are', () => {
    const extensions: ParsedExtension[] = [
      {
        name: 'certificatePolicies',
        critical: false,
        policies: [
          {
            oid: '1.2.3',
            qualifiers: [
              { cps: 'http://pki.example.com/cps' },
              { userNotice: { explicitText: 'Hi', encoding: 'utf8', organization: 'Ex', noticeNumbers: [1, 2] } },
            ],
          },
        ],
      },
      { name: 'tlsFeature', critical: false, features: ['status_request', 99] },
      { name: 'policyConstraints', critical: true, requireExplicitPolicy: 0 },
      { name: 'inhibitAnyPolicy', critical: true, skipCerts: 1 },
    ];
    assert.deepEqual(
      frozen(extensions).map((extension, i) => signingExtension(extension, `extensions[${i}]`)),
      extensions,
    );
  });

  test('signingAttribute refuses a text value its string type cannot hold', () => {
    assert.throws(
      () => signingAttribute({ type: 'commonName', value: '\u0100', encoding: 'teletex' }, 'subject[0][0]'),
      (error: unknown) =>
        error instanceof Refusal &&
        error.message ===
          'convert parse result: subject[0][0].value has a character beyond U+00FF, which encoding teletex holds as one octet each; use encoding utf8',
    );
  });
});

describe('copies of parse result values', () => {
  test("refuse what isn't plain data without keeping the clone error, which quotes the value, as the cause", () => {
    const secret = () => 'hunter2';
    const parsedWithFunction = {
      ...COMPUTER,
      extensions: [{ name: 'keyUsage', critical: true, usages: [secret] }],
    } as unknown as ParsedCertificate;
    assert.throws(
      () => signOptionsFrom(parsedWithFunction),
      (error: unknown) =>
        error instanceof Refusal &&
        !('cause' in error) &&
        error.message ===
          'convert parse result: extensions[0] must be plain data (strings, numbers, lists and objects)',
    );
  });
});

describe('csrOptionsFrom', () => {
  test('refuses a version other than 1, and versionDer', () => {
    const parsed: ParsedCsr = { ...COMPUTER_CSR, attributes: { other: [] } };
    for (const changes of [
      { version: 2 },
      { version: undefined, versionDer: '0100000000000000' },
      { version: undefined },
    ]) {
      assert.throws(
        () => csrOptionsFrom({ ...parsed, ...changes }),
        (error: unknown) =>
          error instanceof Refusal &&
          error.message.endsWith(
            " can't be signed again: createCsr writes version 1 (PKCS #10); set version to 1 in the parse result to make it as version 1",
          ),
      );
    }
  });

  test('refuses an attribute createCsr cannot write, instead of dropping it', () => {
    assert.throws(
      () => csrOptionsFrom(frozen(COMPUTER_CSR)),
      (error: unknown) =>
        error instanceof Refusal &&
        error.message ===
          "convert parse result: attributes.other[0] (1.3.6.1.4.1.311.13.2.3) is an attribute createCsr can't write; remove it from the parse result to make the CSR without it",
    );
  });

  test('never shares objects with the parse result', () => {
    const parsed: ParsedCsr = structuredClone({ ...COMPUTER_CSR, attributes: { other: [], challengePassword: 'x' } });
    const before = structuredClone(parsed);
    changeEverything(csrOptionsFrom(parsed));
    assert.deepEqual(parsed, before);
  });

  test('gives the content that makes the request again', () => {
    const parsed: ParsedCsr = { ...COMPUTER_CSR, attributes: { other: [] } };
    const options = csrOptionsFrom(frozen(parsed));
    assert.deepEqual(options, {
      subject: [[{ type: 'commonName', value: 'ws01.example.com', encoding: 'utf8' }]],
      extensions: [
        { name: 'microsoftTemplateName', critical: false, templateName: 'Machine', encoding: 'bmp' },
        { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'ws01.example.com' }] },
        { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
      ],
      ordering: 'asGiven',
    });
    checkContent('create CSR', options, 'request');
  });

  test('keeps challengePassword and unstructuredName', () => {
    const parsed: ParsedCsr = {
      ...COMPUTER_CSR,
      requestedExtensions: [{ name: 'subjectKeyIdentifier', critical: false, keyIdentifier: '0102' }],
      attributes: { challengePassword: 'secret', unstructuredName: 'ws01', other: [] },
    };
    const options = csrOptionsFrom(frozen(parsed));
    assert.deepEqual(options.attributes, { challengePassword: 'secret', unstructuredName: 'ws01' });
    assert.deepEqual(options.extensions, [{ name: 'subjectKeyIdentifier', critical: false, keyIdentifier: '0102' }]);
    assert.deepEqual(csrOptionsFrom({ ...parsed, attributes: { unstructuredName: 'ws01', other: [] } }).attributes, {
      unstructuredName: 'ws01',
    });
  });

  test("keeps the challenge password's string type, unless the type doesn't allow its characters", () => {
    const password = (attributes: object) =>
      csrOptionsFrom({ ...COMPUTER_CSR, attributes: { ...attributes, other: [] } }).attributes;
    for (const [challengePassword, challengePasswordEncoding] of [
      ['secret', 'printable'],
      ['sécret', 'bmp'],
      ['x'.repeat(5000), 'printable'],
    ]) {
      const attributes = { challengePassword, challengePasswordEncoding };
      assert.deepEqual(password(attributes), attributes);
    }
    assert.deepEqual(password({ challengePassword: 'sec_ret', challengePasswordEncoding: 'printable' }), {
      challengePassword: 'sec_ret',
    });
    assert.throws(
      () => password({ challengePassword: 'secret', challengePasswordEncoding: 'visible' }),
      (error: unknown) =>
        error instanceof Refusal &&
        /^convert parse result: attributes\.challengePasswordEncoding must be utf8, .*, numeric$/.test(error.message),
    );
    assert.throws(
      () => password({ challengePasswordEncoding: 'printable' }),
      /attributes\.challengePasswordEncoding is the string type of challengePassword; leave it out without one$/,
    );
  });
});

describe('shared tables', () => {
  test('identifiers', () => {
    assert.deepEqual(OTHER_NAME_OIDS, {
      userPrincipalName: '1.3.6.1.4.1.311.20.2.3',
      permanentIdentifier: '1.3.6.1.5.5.7.8.3',
      hardwareModuleName: '1.3.6.1.5.5.7.8.4',
      xmppAddr: '1.3.6.1.5.5.7.8.5',
      srvName: '1.3.6.1.5.5.7.8.7',
      smtpUtf8Mailbox: '1.3.6.1.5.5.7.8.9',
      microsoftSid: '1.3.6.1.4.1.311.25.2.1',
    });
    assert.deepEqual(ACCESS_METHOD_OIDS, { caIssuers: '1.3.6.1.5.5.7.48.2', ocsp: '1.3.6.1.5.5.7.48.1' });
    assert.deepEqual(POLICY_QUALIFIER_OIDS, { cps: '1.3.6.1.5.5.7.2.1', userNotice: '1.3.6.1.5.5.7.2.2' });
    assert.deepEqual(CSR_ATTRIBUTE_OIDS, {
      challengePassword: '1.2.840.113549.1.9.7',
      unstructuredName: '1.2.840.113549.1.9.2',
      extensionRequest: '1.2.840.113549.1.9.14',
      microsoftExtensionRequest: '1.3.6.1.4.1.311.2.1.14',
    });
    assert.deepEqual(STRING_TAGS, {
      utf8: 12,
      printable: 19,
      ia5: 22,
      teletex: 20,
      bmp: 30,
      universal: 28,
      numeric: 18,
    });
  });
});

describe('rawStandIn and withRawStandIns', () => {
  const dirName = {
    type: 'dirName' as const,
    value: [
      [{ type: 'commonName', value: 'CA', encoding: 'utf8' as const }],
      [{ type: '2.5.4.99', der: '1203313233' }],
    ],
  };
  const raw = { type: 'raw' as const, der: 'a003020101' };
  const other = { type: 'otherName' as const, oid: '1.2.3', value: { der: '300302010a' } };
  const dns = { type: 'dns' as const, value: 'example.com' };
  const shown = {
    type: 'dirName' as const,
    value: [[{ type: 'commonName', value: 'CA', encoding: 'utf8' as const }], [{ type: '2.5.4.99', der: '3000' }]],
  };

  test('replaces every raw part of a general name by a small stand-in, and nothing else', () => {
    assert.deepEqual(rawStandIn(raw), { type: 'raw', der: '8200' });
    assert.deepEqual(rawStandIn(other), { type: 'otherName', oid: '1.2.3', value: { der: '0500' } });
    assert.deepEqual(rawStandIn(dirName), shown);
    assert.equal(rawStandIn(dns), dns);
    const typedOther: ParsedGeneralName = { type: 'otherName', oid: '1.3.6.1.4.1.311.20.2.3', value: { utf8: 'a@b' } };
    assert.equal(rawStandIn(typedOther), typedOther);
  });

  test('replaces the general names in every extension that holds them, leaving the input as it was', () => {
    const extensions: NamedExtension[] = [
      { name: 'subjectAltName', critical: false, names: [raw, dns, dirName] },
      {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: 'caIssuers', location: raw }],
      },
      {
        name: 'crlDistributionPoints',
        critical: false,
        points: [{ fullName: [other], crlIssuer: [dirName] }, { reasons: ['keyCompromise'] }],
      },
      {
        name: 'nameConstraints',
        critical: true,
        permitted: [dirName, { type: 'dns', value: 'example.com' }],
        excluded: [{ type: 'ip', value: '10.0.0.0/8' }, dirName],
      },
      // only excluded subtrees
      { name: 'nameConstraints', critical: true, excluded: [dirName] },
    ];
    const before = structuredClone(extensions);
    const after = extensions.map((extension) => withRawStandIns(extension));
    assert.deepEqual(extensions, before);
    assert.deepEqual(after, [
      { name: 'subjectAltName', critical: false, names: [{ type: 'raw', der: '8200' }, dns, shown] },
      {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: 'caIssuers', location: { type: 'raw', der: '8200' } }],
      },
      {
        name: 'crlDistributionPoints',
        critical: false,
        points: [
          { fullName: [{ type: 'otherName', oid: '1.2.3', value: { der: '0500' } }], crlIssuer: [shown] },
          { reasons: ['keyCompromise'] },
        ],
      },
      {
        name: 'nameConstraints',
        critical: true,
        permitted: [shown, { type: 'dns', value: 'example.com' }],
        excluded: [{ type: 'ip', value: '10.0.0.0/8' }, shown],
      },
      { name: 'nameConstraints', critical: true, excluded: [shown] },
    ]);
    // an extension without general names is given back as it is
    const usage: NamedExtension = { name: 'keyUsage', critical: true, usages: ['keyCertSign'] };
    assert.equal(withRawStandIns(usage), usage);
  });

  // a stand-in that signing refuses would make a reader give every extension that holds one raw
  test("every stand-in passes signing's checks, whatever bytes it stands for", () => {
    // more bytes than one DER element, which signing refuses
    const der = '05000500';
    const names: ParsedGeneralName[] = [
      { type: 'raw', der },
      { type: 'otherName', oid: '1.2.3', value: { der } },
      { type: 'dirName', value: [[{ type: 'title', der }]] },
    ];
    for (const name of names) {
      const extensions: NamedExtension[] = [
        { name: 'subjectAltName', critical: false, names: [name] },
        { name: 'authorityInfoAccess', critical: false, access: [{ method: 'caIssuers', location: name }] },
        { name: 'crlDistributionPoints', critical: false, points: [{ fullName: [name], crlIssuer: [name] }] },
      ];
      // a name constraint has no raw or otherName form
      if (name.type === 'dirName')
        extensions.push({ name: 'nameConstraints', critical: true, permitted: [name], excluded: [name] });
      for (const extension of extensions) {
        assert.throws(() => signingExtension(extension, 'extension'), Refusal);
        checkExtension('sign certificate', 'extension', {
          ...signingExtension(withRawStandIns(extension), 'extension'),
        });
      }
    }
  });
});
