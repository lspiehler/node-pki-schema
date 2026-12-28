// Pins every exported table and limit to a literal. The literals are node-openssl-cert3's (its src/ on master, where
// these tables came from), not copies of this package's: the schema must say exactly what cert3 says, so a changed
// entry, order or number fails here and has to be made on purpose in both.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ERROR_CODES } from './errors.ts';
import { PRINTABLE, SUBJECT_LIMITS, SUBJECT_OIDS, SUBJECT_TYPES, checkSubject, naturalEncoding } from './subject.ts';
import { GENERAL_NAME_TYPES, OTHER_NAME_KINDS } from './names.ts';
import { MAX_SKIP_CERTS, NAME_CONSTRAINT_TYPES } from './constraints.ts';
import { ACCESS_METHODS, CRL_REASONS } from './locations.ts';
import { MAX_DISPLAY_TEXT } from './policies.ts';
import {
  CA_ONLY_EXTENSIONS,
  EXTENDED_KEY_USAGES,
  EXTENDED_KEY_USAGE_OIDS,
  EXTENSION_OIDS,
  EXTENSION_ORDER,
  KEY_USAGES,
  MAX_KEY_IDENTIFIER,
  TLS_FEATURES,
  defaultCritical,
  type Extension,
} from './extensions.ts';
import {
  CURVES,
  DEFAULT_HASH,
  HASHES,
  HASH_BYTES,
  MAX_PASSPHRASE_BYTES,
  MAX_RSA_BITS,
  MIN_RSA_BITS,
  ML_DSA,
  PADDINGS,
  chooseSignature,
  type SignatureOptions,
  type PublicKeyDetails,
} from './key.ts';
import {
  CONTENT_OPTIONS,
  CSR_OPTIONS,
  MAX_CHALLENGE_PASSWORD_BYTES,
  MAX_SERIAL_BYTES,
  checkSerialNumber,
} from './content.ts';

describe('subject tables', () => {
  test('SUBJECT_TYPES', () => {
    assert.deepEqual(SUBJECT_TYPES, [
      'domainComponent',
      'countryName',
      'stateOrProvinceName',
      'localityName',
      'postalCode',
      'streetAddress',
      'organizationName',
      'surname',
      'givenName',
      'organizationalUnitName',
      'commonName',
      'emailAddress',
      'jurisdictionCountryName',
      'jurisdictionStateOrProvinceName',
      'jurisdictionLocalityName',
      'businessCategory',
      'serialNumber',
      'title',
      'UID',
      'initials',
      'generationQualifier',
      'dnQualifier',
      'pseudonym',
      'organizationIdentifier',
      'unstructuredName',
      'unstructuredAddress',
    ]);
  });

  test('SUBJECT_OIDS', () => {
    assert.deepEqual(SUBJECT_OIDS, {
      domainComponent: '0.9.2342.19200300.100.1.25',
      countryName: '2.5.4.6',
      stateOrProvinceName: '2.5.4.8',
      localityName: '2.5.4.7',
      postalCode: '2.5.4.17',
      streetAddress: '2.5.4.9',
      organizationName: '2.5.4.10',
      surname: '2.5.4.4',
      givenName: '2.5.4.42',
      organizationalUnitName: '2.5.4.11',
      commonName: '2.5.4.3',
      emailAddress: '1.2.840.113549.1.9.1',
      jurisdictionCountryName: '1.3.6.1.4.1.311.60.2.1.3',
      jurisdictionStateOrProvinceName: '1.3.6.1.4.1.311.60.2.1.2',
      jurisdictionLocalityName: '1.3.6.1.4.1.311.60.2.1.1',
      businessCategory: '2.5.4.15',
      serialNumber: '2.5.4.5',
      title: '2.5.4.12',
      UID: '0.9.2342.19200300.100.1.1',
      initials: '2.5.4.43',
      generationQualifier: '2.5.4.44',
      dnQualifier: '2.5.4.46',
      pseudonym: '2.5.4.65',
      organizationIdentifier: '2.5.4.97',
      unstructuredName: '1.2.840.113549.1.9.2',
      unstructuredAddress: '1.2.840.113549.1.9.8',
    });
    // the keys in SUBJECT_TYPES order, as cert3 lists them
    assert.deepEqual(Object.keys(SUBJECT_OIDS), [...SUBJECT_TYPES]);
  });

  test('SUBJECT_LIMITS', () => {
    assert.deepEqual(SUBJECT_LIMITS, {
      countryName: { min: 2, max: 2, characters: 'printable' },
      jurisdictionCountryName: { min: 2, max: 2, characters: 'printable' },
      stateOrProvinceName: { max: 128 },
      localityName: { max: 128 },
      organizationName: { max: 64 },
      organizationalUnitName: { max: 64 },
      commonName: { max: 64 },
      serialNumber: { max: 64, characters: 'printable' },
      emailAddress: { max: 128, characters: 'ascii' },
      surname: { max: 32768 },
      givenName: { max: 32768 },
      initials: { max: 32768 },
      dnQualifier: { characters: 'printable' },
      domainComponent: { characters: 'ascii' },
      mail: { max: 256, characters: 'ascii' },
    });
  });

  test('PRINTABLE', () => {
    assert.equal(PRINTABLE.source, "^[A-Za-z0-9 '()+,\\-./:=?]*$");
    assert.equal(PRINTABLE.flags, '');
  });

  test("LDAP's mail is limited when given by its object identifier", () => {
    const mail = '0.9.2342.19200300.100.1.3';
    checkSubject('test step', 'subject', [[{ type: mail, value: 'a'.repeat(256) }]]);
    assert.throws(() => {
      checkSubject('test step', 'subject', [[{ type: mail, value: 'a'.repeat(257) }]]);
    }, /subject\[0\]\[0\]\.value is 257 characters; mail allows at most 256$/);
    assert.equal(naturalEncoding({ type: mail, value: 'a' }, 'default'), 'ia5');
  });
});

describe('name tables', () => {
  test('GENERAL_NAME_TYPES', () => {
    // raw is new in 0.2 (ADR 0003): cert3 0.2 doesn't take it yet
    assert.deepEqual(GENERAL_NAME_TYPES, ['dns', 'ip', 'email', 'uri', 'registeredId', 'dirName', 'otherName', 'raw']);
  });

  test('OTHER_NAME_KINDS', () => {
    // der is new in 0.2 (ADR 0003): cert3 0.2 doesn't take it yet
    assert.deepEqual(OTHER_NAME_KINDS, [
      'utf8',
      'ia5',
      'printable',
      'bmp',
      'octetString',
      'utcTime',
      'generalizedTime',
      'permanentIdentifier',
      'der',
    ]);
  });

  test('NAME_CONSTRAINT_TYPES', () => {
    assert.deepEqual(NAME_CONSTRAINT_TYPES, ['dns', 'email', 'uri', 'ip', 'dirName']);
  });

  test('ACCESS_METHODS', () => {
    assert.deepEqual(ACCESS_METHODS, ['caIssuers', 'ocsp']);
  });

  test('CRL_REASONS', () => {
    assert.deepEqual(CRL_REASONS, [
      'keyCompromise',
      'cACompromise',
      'affiliationChanged',
      'superseded',
      'cessationOfOperation',
      'certificateHold',
      'privilegeWithdrawn',
      'aACompromise',
    ]);
  });
});

describe('extension tables', () => {
  test('EXTENSION_ORDER', () => {
    assert.deepEqual(EXTENSION_ORDER, [
      'subjectKeyIdentifier',
      'authorityKeyIdentifier',
      'basicConstraints',
      'keyUsage',
      'extendedKeyUsage',
      'certificatePolicies',
      'policyConstraints',
      'inhibitAnyPolicy',
      'nameConstraints',
      'crlDistributionPoints',
      'authorityInfoAccess',
      'tlsFeature',
      'subjectAltName',
      'microsoftTemplateName',
      'microsoftTemplateInformation',
      'microsoftApplicationPolicies',
      'microsoftSid',
      'ocspNoCheck',
      'signedCertificateTimestamps',
    ]);
  });

  test('EXTENSION_OIDS', () => {
    assert.deepEqual(EXTENSION_OIDS, {
      subjectAltName: '2.5.29.17',
      keyUsage: '2.5.29.15',
      extendedKeyUsage: '2.5.29.37',
      basicConstraints: '2.5.29.19',
      subjectKeyIdentifier: '2.5.29.14',
      authorityKeyIdentifier: '2.5.29.35',
      certificatePolicies: '2.5.29.32',
      crlDistributionPoints: '2.5.29.31',
      authorityInfoAccess: '1.3.6.1.5.5.7.1.1',
      tlsFeature: '1.3.6.1.5.5.7.1.24',
      nameConstraints: '2.5.29.30',
      policyConstraints: '2.5.29.36',
      inhibitAnyPolicy: '2.5.29.54',
      microsoftTemplateInformation: '1.3.6.1.4.1.311.21.7',
      microsoftTemplateName: '1.3.6.1.4.1.311.20.2',
      microsoftApplicationPolicies: '1.3.6.1.4.1.311.21.10',
      microsoftSid: '1.3.6.1.4.1.311.25.2',
      ocspNoCheck: '1.3.6.1.5.5.7.48.1.5',
      signedCertificateTimestamps: '1.3.6.1.4.1.11129.2.4.2',
    });
  });

  test('CA_ONLY_EXTENSIONS', () => {
    assert.deepEqual(CA_ONLY_EXTENSIONS, ['nameConstraints', 'policyConstraints', 'inhibitAnyPolicy']);
  });

  test('KEY_USAGES', () => {
    assert.deepEqual(KEY_USAGES, [
      'digitalSignature',
      'nonRepudiation',
      'keyEncipherment',
      'dataEncipherment',
      'keyAgreement',
      'keyCertSign',
      'cRLSign',
      'encipherOnly',
      'decipherOnly',
    ]);
  });

  test('EXTENDED_KEY_USAGE_OIDS and EXTENDED_KEY_USAGES', () => {
    assert.deepEqual(EXTENDED_KEY_USAGE_OIDS, {
      serverAuth: '1.3.6.1.5.5.7.3.1',
      clientAuth: '1.3.6.1.5.5.7.3.2',
      codeSigning: '1.3.6.1.5.5.7.3.3',
      emailProtection: '1.3.6.1.5.5.7.3.4',
      timeStamping: '1.3.6.1.5.5.7.3.8',
      OCSPSigning: '1.3.6.1.5.5.7.3.9',
      ipsecIKE: '1.3.6.1.5.5.7.3.17',
      msCodeInd: '1.3.6.1.4.1.311.2.1.21',
      msCodeCom: '1.3.6.1.4.1.311.2.1.22',
      msCTLSign: '1.3.6.1.4.1.311.10.3.1',
      msEFS: '1.3.6.1.4.1.311.10.3.4',
      msSmartcardLogin: '1.3.6.1.4.1.311.20.2.2',
      anyExtendedKeyUsage: '2.5.29.37.0',
    });
    assert.deepEqual(EXTENDED_KEY_USAGES, [
      'serverAuth',
      'clientAuth',
      'codeSigning',
      'emailProtection',
      'timeStamping',
      'OCSPSigning',
      'ipsecIKE',
      'msCodeInd',
      'msCodeCom',
      'msCTLSign',
      'msEFS',
      'msSmartcardLogin',
      'anyExtendedKeyUsage',
    ]);
  });

  test('TLS_FEATURES', () => {
    assert.deepEqual(TLS_FEATURES, { status_request: 5, status_request_v2: 17 });
  });

  test('defaultCritical, for every named extension', () => {
    const critical = (extension: Exclude<Extension, { oid: string }>, subjectLength = 1) =>
      defaultCritical(
        extension,
        Array.from({ length: subjectLength }, () => [{ type: 'commonName', value: 'x' }]),
      );
    assert.equal(critical({ name: 'subjectAltName', names: [] }), false);
    assert.equal(critical({ name: 'subjectAltName', names: [] }, 0), true);
    assert.equal(critical({ name: 'basicConstraints', ca: false }), false);
    assert.equal(critical({ name: 'basicConstraints', ca: true }), true);
    assert.equal(critical({ name: 'keyUsage', usages: [] }), true);
    assert.equal(critical({ name: 'nameConstraints' }), true);
    assert.equal(critical({ name: 'policyConstraints' }), true);
    assert.equal(critical({ name: 'inhibitAnyPolicy', skipCerts: 0 }), true);
    assert.equal(critical({ name: 'extendedKeyUsage', usages: [] }), false);
    assert.equal(critical({ name: 'subjectKeyIdentifier' }), false);
    assert.equal(critical({ name: 'authorityKeyIdentifier' }), false);
    assert.equal(critical({ name: 'certificatePolicies', policies: [] }), false);
    assert.equal(critical({ name: 'crlDistributionPoints', points: [] }), false);
    assert.equal(critical({ name: 'authorityInfoAccess', access: [] }), false);
    assert.equal(critical({ name: 'tlsFeature', features: [] }), false);
    assert.equal(critical({ name: 'microsoftTemplateInformation', template: '1.2.3' }), false);
    assert.equal(critical({ name: 'microsoftTemplateName', templateName: 'Machine' }), false);
    assert.equal(critical({ name: 'microsoftApplicationPolicies', policies: [] }), false);
    assert.equal(critical({ name: 'microsoftSid', sid: 'S-1-5-18' }), false);
    assert.equal(critical({ name: 'ocspNoCheck' }), false);
    assert.equal(critical({ name: 'signedCertificateTimestamps', timestamps: [] }), false);
  });
});

describe('key tables', () => {
  test('CURVES, ML_DSA, HASHES, HASH_BYTES, PADDINGS and DEFAULT_HASH', () => {
    assert.deepEqual(CURVES, ['P-256', 'P-384', 'P-521']);
    assert.deepEqual(ML_DSA, ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
    assert.deepEqual(HASHES, ['sha256', 'sha384', 'sha512']);
    assert.deepEqual(HASH_BYTES, { sha256: 32, sha384: 48, sha512: 64 });
    assert.deepEqual(PADDINGS, ['pkcs1', 'pss']);
    // cert3 has no constant for it: OpenSSL's default for RSA and EC keys, as its SignatureOptions.hash says
    assert.equal(DEFAULT_HASH, 'sha256');
  });

  test('the signature chosen for each kind of key', () => {
    const choose = (signature: SignatureOptions, key: PublicKeyDetails) => chooseSignature('test step', signature, key);
    const rsa = { type: 'rsa', details: { modulusLength: 2048 } };
    assert.deepEqual(choose({}, rsa), { scheme: 'pkcs1', hash: 'sha256', hashGiven: false, paddingGiven: false });
    assert.deepEqual(choose({ padding: 'pkcs1' }, rsa), {
      scheme: 'pkcs1',
      hash: 'sha256',
      hashGiven: false,
      paddingGiven: true,
    });
    assert.deepEqual(choose({ hash: 'sha384' }, rsa), {
      scheme: 'pkcs1',
      hash: 'sha384',
      hashGiven: true,
      paddingGiven: false,
    });
    assert.deepEqual(choose({ padding: 'pss' }, rsa), { scheme: 'pss', hash: 'sha256', key: 'rsa' });
    const ec = { type: 'ec', details: { namedCurve: 'prime256v1' } };
    assert.deepEqual(choose({}, ec), { scheme: 'ecdsa', hash: 'sha256', hashGiven: false });
    assert.deepEqual(choose({ hash: 'sha512' }, ec), { scheme: 'ecdsa', hash: 'sha512', hashGiven: true });
    assert.deepEqual(choose({}, { type: 'ed25519', details: {} }), { scheme: 'pure', type: 'ed25519' });
    assert.deepEqual(choose({}, { type: undefined, details: {} }), { scheme: 'pure', type: undefined });
    const restricted = { type: 'rsa-pss', details: { modulusLength: 2048 } };
    assert.deepEqual(choose({}, restricted), { scheme: 'pss', hash: 'sha256', key: 'restricted' });
    const withParameters = {
      type: 'rsa-pss',
      details: { modulusLength: 2048, hashAlgorithm: 'sha384', mgf1HashAlgorithm: 'sha384', saltLength: 48 },
    };
    assert.deepEqual(choose({}, withParameters), { scheme: 'pss', hash: 'sha384', key: 'restrictedWithParameters' });
  });
});

describe('option lists and error codes', () => {
  test('CONTENT_OPTIONS', () => {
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
  });

  test('CSR_OPTIONS', () => {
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

  test('ERROR_CODES, in the order cert3 lists ErrorCode', () => {
    assert.deepEqual(ERROR_CODES, [
      'OPENSSL_NOT_FOUND',
      'OPENSSL_TOO_OLD',
      'OPENSSL_FAILED',
      'TIMEOUT',
      'ABORTED',
      'WORKING_FOLDER_FAILED',
      'CSR_SIGNATURE_INVALID',
      'INVALID_OPTION',
      // new in 0.2 (ADR 0003): the readers fail with it
      'UNREADABLE_INPUT',
    ]);
  });
});

describe('limits', () => {
  test('every MAX_ and MIN_ number', () => {
    assert.deepEqual(
      {
        MAX_SKIP_CERTS,
        MAX_DISPLAY_TEXT,
        MAX_KEY_IDENTIFIER,
        MAX_PASSPHRASE_BYTES,
        MIN_RSA_BITS,
        MAX_RSA_BITS,
        MAX_SERIAL_BYTES,
        MAX_CHALLENGE_PASSWORD_BYTES,
      },
      {
        MAX_SKIP_CERTS: 255,
        MAX_DISPLAY_TEXT: 200,
        MAX_KEY_IDENTIFIER: 64,
        MAX_PASSPHRASE_BYTES: 1024,
        MIN_RSA_BITS: 2048,
        MAX_RSA_BITS: 16384,
        MAX_SERIAL_BYTES: 20,
        MAX_CHALLENGE_PASSWORD_BYTES: 16384,
      },
    );
  });

  test('a random serial number is 20 bytes, positive, with the bit below the top one set', () => {
    for (let i = 0; i < 64; i++) {
      const serial = checkSerialNumber('test step', undefined);
      assert.match(serial, /^[0-9a-f]{40}$/);
      assert.equal(Number.parseInt(serial.slice(0, 2), 16) & 0xc0, 0x40);
    }
  });
});
