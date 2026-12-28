// Pins every refusal text exactly: each `throw new Refusal(` in src/ is reached here at least once and its whole
// message compared, so a changed word, a dropped character or a reworded fix fails a test. Callers show these texts
// to users and node-openssl-cert3 and node-pki-signer2 must read the same, so a change has to be deliberate.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import {
  checkAscii,
  checkChoice,
  checkDerElement,
  checkFields,
  checkOid,
  checkSignal,
  checkText,
  snapshot,
} from './checks.ts';
import { checkSubject, stringValueDer } from './subject.ts';
import { checkGeneralName, checkGeneralNames } from './names.ts';
import { checkIpRange, checkNameConstraints, checkSkipCerts } from './constraints.ts';
import { checkAccess, checkPoints } from './locations.ts';
import { checkPolicies } from './policies.ts';
import { checkExtensions } from './extensions.ts';
import { csrOptionsFrom, signOptionsFrom, type ParsedCertificate, type ParsedCsr } from './parsed.ts';
import {
  checkKeyAlgorithm,
  checkKeyReference,
  checkPassphrase,
  chooseSignature,
  openCheckedKey,
  type SignatureOptions,
  type PublicKeyDetails,
} from './key.ts';
import { checkKeyDer, readKeyBlock } from './key-encryption.ts';
import {
  AES256_CBC,
  NULL,
  PASSPHRASE,
  PBES2,
  PBKDF2,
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
import { checkChallengePassword, checkSerialNumber, checkValidity, onePem } from './content.ts';

const STEP = 'test step';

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

/** The refusal's whole message is the step, a colon and exactly this reason */
function refuses(run: () => unknown, reason: string): void {
  const caught = refusal(run);
  assert.equal(caught.reason, reason);
  assert.equal(caught.message, `${STEP}: ${reason}`);
}

const PRINTABLE_CHARACTERS = "letters, digits, space and ' ( ) + , - . / : = ?";

describe('checks.ts refusal texts', () => {
  test('checkText', () => {
    refuses(() => {
      checkText(STEP, 'name', '');
    }, 'name must be a non-empty string');
    refuses(() => {
      checkText(STEP, 'name', 'a\tb');
    }, 'name contains a control character (such as a line break or tab); remove it');
    refuses(() => {
      checkText(STEP, 'name', 'a\uD800b');
    }, "name isn't well-formed Unicode (it holds a lone surrogate)");
  });

  test('checkAscii', () => {
    refuses(() => {
      checkAscii(STEP, 'name', 'é', 'the hint');
    }, 'name must be ASCII: the hint');
  });

  test('checkOid', () => {
    refuses(() => {
      checkOid(STEP, 'oid', '1');
    }, 'oid must be an object identifier in dotted form, such as 1.3.6.1.4.1.311.20.2.3');
  });

  test('checkFields', () => {
    refuses(() => checkFields(STEP, 'options', [], ['a']), 'options must be a plain object');
    refuses(
      () => checkFields(STEP, 'options', { a: 1, c: 2 }, ['a', 'b']),
      'options has no option "c"; the options are a, b',
    );
  });

  test('checkSignal', () => {
    refuses(() => {
      checkSignal(STEP, 'stop');
    }, "signal must be an AbortSignal (from an AbortController or AbortSignal.timeout); leave it out if the call can't be cancelled");
  });

  test('snapshot', () => {
    refuses(() => snapshot(STEP, [] as object), 'options must be an object');
    const withFunction: object = { run: () => undefined };
    refuses(() => snapshot(STEP, withFunction), 'options must be plain data (strings, numbers, lists and objects)');
    const list: string[] = [];
    list[1] = 'a';
    const withHole: object = { names: { list } };
    refuses(() => snapshot(STEP, withHole), 'names.list is a list with a missing item');
  });

  test('checkChoice', () => {
    refuses(
      () => checkChoice(STEP, 'ordering', 'other', ['recommended', 'asGiven'], 'recommended'),
      'ordering must be recommended or asGiven',
    );
  });
});

describe('subject.ts refusal texts', () => {
  const subject = (attribute: Record<string, unknown>) => () => {
    checkSubject(STEP, 'subject', [[attribute]]);
  };

  test('checkSubject', () => {
    refuses(() => {
      checkSubject(STEP, 'subject', 'CN=x');
    }, 'subject must be a list of RDNs (an empty list is an empty subject)');
    refuses(() => {
      checkSubject(STEP, 'subject', [[]]);
    }, "subject[0] must be a non-empty list of attributes, such as [{ type: 'commonName', value: 'host01' }]");
    refuses(
      subject({ type: 'CN', value: 'x' }),
      'subject[0][0].type "CN" isn\'t a known subject type; use one of domainComponent, countryName, stateOrProvinceName, localityName, postalCode, streetAddress, organizationName, surname, givenName, organizationalUnitName, commonName, emailAddress, jurisdictionCountryName, jurisdictionStateOrProvinceName, jurisdictionLocalityName, businessCategory, serialNumber, title, UID, initials, generationQualifier, dnQualifier, pseudonym, organizationIdentifier, unstructuredName, unstructuredAddress, or an object identifier',
    );
  });

  test('limits', () => {
    refuses(
      subject({ type: 'countryName', value: 'USA' }),
      'subject[0][0].value must be exactly 2 characters for countryName',
    );
    refuses(
      subject({ type: '2.5.4.3', value: 'a'.repeat(65) }),
      'subject[0][0].value is 65 characters; commonName allows at most 64',
    );
    refuses(
      subject({ type: 'countryName', value: 'U_' }),
      `subject[0][0].value must be a PrintableString for countryName: ${PRINTABLE_CHARACTERS}`,
    );
  });

  test('encoding', () => {
    refuses(
      subject({ type: 'commonName', value: 'x', encoding: 'bmp' }),
      'subject[0][0].encoding must be utf8 or printable or ia5',
    );
    refuses(
      subject({ type: '2.5.4.6', value: 'US', encoding: 'utf8' }),
      'subject[0][0].encoding must be printable, the only string type countryName takes; or leave it out',
    );
    refuses(
      subject({ type: 'commonName', value: 'a_b', encoding: 'printable' }),
      `subject[0][0].value has characters a PrintableString can't hold; use encoding utf8, or only ${PRINTABLE_CHARACTERS}`,
    );
  });
});

describe('names.ts refusal texts', () => {
  const name = (value: unknown) => () => {
    checkGeneralName(STEP, 'names[0]', value);
  };
  const other = (value: unknown) => name({ type: 'otherName', oid: '1.2.3', value });

  test('checkGeneralNames', () => {
    refuses(() => {
      checkGeneralNames(STEP, 'names', []);
    }, "names must be a non-empty list of names, such as [{ type: 'dns', value: 'host01.example.com' }]");
  });

  test('checkGeneralName', () => {
    refuses(
      name({ type: 'dns', oid: '1.2.3', value: 'a' }),
      'names[0] has no option "oid"; only otherName names take one',
    );
    refuses(
      name({ type: 'ip', value: 'fe80::1%eth0' }),
      'names[0].value must be an IPv4 or IPv6 address, such as 192.0.2.1 or 2001:db8::1',
    );
    refuses(name({ type: 'dirName', value: [] }), 'names[0].value must hold at least one RDN');
    refuses(
      name({ type: 'DNS', value: 'a' }),
      'names[0].type "DNS" isn\'t a name type; use dns, ip, email, uri, registeredId, dirName, otherName, raw',
    );
  });

  test('otherName values', () => {
    refuses(
      other({ utf8: 'a', ia5: 'b' }),
      "names[0].value must be an object with one of utf8, ia5, printable, bmp, octetString, utcTime, generalizedTime, permanentIdentifier, der, such as { utf8: 'user@example.com' }",
    );
    refuses(
      other({ printable: 'a_b' }),
      `names[0].value.printable must be a non-empty PrintableString: ${PRINTABLE_CHARACTERS}`,
    );
    refuses(
      other({ octetString: '012' }),
      'names[0].value.octetString must be hex with an even number of digits, such as 0102',
    );
    refuses(
      other({ utcTime: '261307120000Z' }),
      'names[0].value.utcTime must be a real UTC time as YYMMDDHHMMSSZ, such as 261207120000Z',
    );
    refuses(
      other({ generalizedTime: '261207120000Z' }),
      'names[0].value.generalizedTime must be a real UTC time as YYYYMMDDHHMMSSZ, such as 20261207120000Z',
    );
    refuses(
      other({ bmp: 'a\u{1F600}' }),
      "names[0].value.bmp has a character beyond U+FFFF, which a BMPString can't hold; use utf8 instead",
    );
  });
});

describe('constraints.ts refusal texts', () => {
  const PATH = 'extensions[0]';
  const constraints = (fields: Record<string, unknown>) => () => {
    checkNameConstraints(STEP, PATH, fields);
  };
  const permitted = (constraint: unknown) => constraints({ permitted: [constraint] });
  const HOST_NAME =
    'must be a host name of whole labels (letters, digits and hyphens), such as example.com; write an internationalized domain name in its xn-- (punycode) form';

  test('the lists', () => {
    refuses(constraints({}), 'extensions[0] needs permitted, excluded or both');
    refuses(
      constraints({ excluded: [] }),
      "extensions[0].excluded must be a non-empty list, such as [{ type: 'dns', value: 'example.com' }]; leave it out for none",
    );
  });

  test('dns', () => {
    refuses(
      constraints({ excluded: [{ type: 'dns', value: '' }] }),
      "extensions[0].excluded[0].value is empty; a constraint on no DNS names at all isn't supported yet",
    );
    refuses(
      permitted({ type: 'dns', value: '.example.com' }),
      'extensions[0].permitted[0].value ".example.com" starts with a dot, which isn\'t DNS constraint syntax (RFC 5280 4.2.1.10); write "example.com", which covers that name and every name under it',
    );
    refuses(permitted({ type: 'dns', value: 'a_b.example.com' }), `extensions[0].permitted[0].value ${HOST_NAME}`);
  });

  test('host names that are IP addresses', () => {
    refuses(
      permitted({ type: 'dns', value: '10.0.0.1' }),
      "extensions[0].permitted[0].value is an IP address, which a host constraint never matches; constrain it as { type: 'ip', value: '10.0.0.1/32' }",
    );
    refuses(
      permitted({ type: 'uri', value: '2001:db8::1' }),
      "extensions[0].permitted[0].value is an IP address, which a host constraint never matches; constrain it as { type: 'ip', value: '2001:db8::1/128' }",
    );
  });

  test('host names are at most 253 characters', () => {
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
    const host = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}`;
    assert.equal(host.length, 253);
    constraints({ permitted: [{ type: 'dns', value: host }] })();
    const longer = `${host.slice(0, -1)}dd`;
    assert.equal(longer.length, 254);
    refuses(permitted({ type: 'dns', value: longer }), `extensions[0].permitted[0].value ${HOST_NAME}`);
  });

  test('email', () => {
    refuses(
      permitted({ type: 'email', value: 'a..b@example.com' }),
      "extensions[0].permitted[0].value must be a mailbox (user@example.com), a host (example.com) or a domain (.example.com); a mailbox's local part is letters, digits and !#$%&'*+/=?^_`{|}~- with single dots between them, as Go reads it",
    );
  });

  test('dirName and the types that cannot be constrained', () => {
    refuses(permitted({ type: 'dirName', value: [] }), 'extensions[0].permitted[0].value must hold at least one RDN');
    refuses(
      permitted({ type: 'otherName', value: 'x' }),
      "extensions[0].permitted[0].type otherName can't be constrained: OpenSSL and Go reject the certificates under a CA with such a constraint; use dns, email, uri, ip, dirName",
    );
    refuses(
      permitted({ type: 'DNS', value: 'example.com' }),
      'extensions[0].permitted[0].type "DNS" isn\'t a constraint type; use dns, email, uri, ip, dirName',
    );
  });

  test('checkIpRange', () => {
    const range = (value: unknown) => () => checkIpRange(STEP, 'range', value);
    refuses(range('10.0.0.0'), 'range must be an IP range in CIDR form, such as 10.0.0.0/8 or 2001:db8::/32');
    refuses(
      range('::ffff:10.0.0.0/104'),
      'range ::ffff:10.0.0.0/104 is an IPv4 range written as IPv6, which never matches an IPv4 address; write 10.0.0.0/8',
    );
    refuses(
      range('::ffff:10.0.0.0/96'),
      'range ::ffff:10.0.0.0/96 is an IPv4 range written as IPv6, which never matches an IPv4 address; write 10.0.0.0/0',
    );
    refuses(
      range('10.0.0.1/8'),
      "range 10.0.0.1/8 has bits set beyond its /8 prefix; write the range's first address, 10.0.0.0/8",
    );
    refuses(
      range('2001:db8::1/32'),
      "range 2001:db8::1/32 has bits set beyond its /32 prefix; write the range's first address, 2001:db8:0:0:0:0:0:0/32",
    );
  });

  test('checkSkipCerts', () => {
    refuses(() => {
      checkSkipCerts(STEP, 'skipCerts', 256);
    }, 'skipCerts must be a whole number from 0 to 255: the number of certificates below this one before it applies');
  });
});

describe('locations.ts refusal texts', () => {
  test('checkAccess', () => {
    refuses(() => {
      checkAccess(STEP, 'access', []);
    }, "access must be a non-empty list, such as [{ method: 'caIssuers', location: { type: 'uri', value: 'http://pki.example.com/ca.crt' } }]");
    refuses(() => {
      checkAccess(STEP, 'access', [{ method: 'OCSP', location: { type: 'uri', value: 'http://ocsp.example.com' } }]);
    }, 'access[0].method "OCSP" isn\'t allowed; use caIssuers, ocsp, or an object identifier');
  });

  test('checkPoints', () => {
    const uri = [{ type: 'uri', value: 'http://pki.example.com/ca.crl' }];
    refuses(() => {
      checkPoints(STEP, 'points', []);
    }, "points must be a non-empty list, such as [{ fullName: [{ type: 'uri', value: 'http://pki.example.com/ca.crl' }] }]");
    refuses(() => {
      checkPoints(STEP, 'points', [{ reasons: ['superseded'] }]);
    }, 'points[0] must have a fullName, a crlIssuer, or both (RFC 5280 4.2.1.13)');
    refuses(() => {
      checkPoints(STEP, 'points', [{ fullName: uri, reasons: ['superseded', 'superseded'] }]);
    }, 'points[0].reasons must be a non-empty list of different reasons from keyCompromise, cACompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold, privilegeWithdrawn, aACompromise; leave it out for a CRL that covers them all');
  });
});

describe('policies.ts refusal texts', () => {
  const policies = (value: unknown) => () => {
    checkPolicies(STEP, 'policies', value);
  };
  const notice = (userNotice: Record<string, unknown>) => policies([{ oid: '1.2.3', qualifiers: [{ userNotice }] }]);

  test('the list and its policies', () => {
    refuses(policies([]), "policies must be a non-empty list, such as [{ oid: '2.23.140.1.2.1' }]");
    refuses(policies([{ oid: '1.2.3' }, { oid: '1.2.3' }]), 'policies[1].oid 1.2.3 is listed twice (RFC 5280 4.2.1.4)');
    refuses(
      policies([{ oid: '1.2.3', qualifiers: [] }]),
      'policies[0].qualifiers must be a non-empty list, or left out',
    );
    refuses(
      policies([{ oid: '1.2.3', qualifiers: [{}] }]),
      'policies[0].qualifiers[0] must have either cps or userNotice',
    );
  });

  test('user notices', () => {
    const at = 'policies[0].qualifiers[0].userNotice';
    refuses(notice({ noticeNumbers: [1] }), `${at} must have an explicitText, an organization, or both`);
    refuses(
      notice({ organization: 'Example', encoding: 'utf8' }),
      `${at}.encoding applies to explicitText; leave it out without one`,
    );
    refuses(notice({ explicitText: 'Hello', noticeNumbers: [1] }), `${at}.noticeNumbers needs an organization`);
    refuses(
      notice({ organization: 'Example', noticeNumbers: [-1] }),
      `${at}.noticeNumbers must be a non-empty list of whole numbers of 0 or more, or left out`,
    );
    refuses(
      notice({ explicitText: 'é'.repeat(201) }),
      `${at}.explicitText is 201 characters; RFC 5280 4.2.1.4 allows at most 200`,
    );
  });
});

describe('extensions.ts refusal texts', () => {
  const extensions =
    (list: unknown, target: 'certificate' | 'request' = 'certificate') =>
    () => {
      checkExtensions(STEP, 'extensions', list, target);
    };
  const one = (extension: unknown) => extensions([extension]);

  test('the list', () => {
    refuses(extensions({}), 'extensions must be a list of extensions');
    refuses(
      extensions([
        { name: 'keyUsage', usages: ['digitalSignature'] },
        { name: 'keyUsage', usages: ['keyEncipherment'] },
      ]),
      'extensions[1] is extension 2.5.29.15 again; list each extension once',
    );
    refuses(
      one({ name: 'inhibitAnyPolicy', skipCerts: 0 }),
      "extensions[0] is inhibitAnyPolicy, which only a CA certificate can have (RFC 5280); add { name: 'basicConstraints', ca: true }, or leave inhibitAnyPolicy out",
    );
    refuses(
      extensions([{ oid: '2.5.29.35', critical: false, der: '0500' }], 'request'),
      "extensions[0] authorityKeyIdentifier names the CA's key, so only a certificate can have it; leave it out of the CSR",
    );
  });

  test('each extension', () => {
    refuses(one(null), 'extensions[0] must be an object with a name, or an oid and der');
    refuses(
      one({ name: 'keyUsage', critical: 'yes', usages: ['digitalSignature'] }),
      'extensions[0].critical must be true or false',
    );
    refuses(
      one({ name: 'subjectInfoAccess' }),
      'extensions[0].name "subjectInfoAccess" isn\'t an extension this version writes; use subjectAltName, keyUsage, extendedKeyUsage, basicConstraints, subjectKeyIdentifier, authorityKeyIdentifier, certificatePolicies, crlDistributionPoints, authorityInfoAccess, tlsFeature, nameConstraints, policyConstraints, inhibitAnyPolicy, microsoftTemplateInformation, microsoftTemplateName, microsoftApplicationPolicies, microsoftSid, ocspNoCheck, signedCertificateTimestamps, or { oid, critical, der }',
    );
  });

  test('basicConstraints, key identifiers and policyConstraints', () => {
    refuses(one({ name: 'basicConstraints', ca: 'yes' }), 'extensions[0].ca must be true or false');
    refuses(
      one({ name: 'basicConstraints', ca: true, pathLength: -1 }),
      'extensions[0].pathLength must be a whole number of 0 or more',
    );
    refuses(
      one({ name: 'basicConstraints', ca: false, pathLength: 0 }),
      'extensions[0].pathLength needs ca: true (RFC 5280 4.2.1.9)',
    );
    refuses(
      one({ name: 'subjectKeyIdentifier', keyIdentifier: 'ab'.repeat(65) }),
      'extensions[0].keyIdentifier must be 1 to 64 bytes in hex, such as a1b2c3; leave it out to have it computed',
    );
    refuses(
      one({ name: 'policyConstraints' }),
      'extensions[0] needs requireExplicitPolicy, inhibitPolicyMapping or both (RFC 5280 4.2.1.11)',
    );
  });

  test('tlsFeature', () => {
    refuses(
      one({ name: 'tlsFeature', features: ['status_request', 5] }),
      'extensions[0].features must be a non-empty list of different features: status_request, status_request_v2, or TLS extension numbers from 0 to 65535',
    );
  });

  test('custom extensions', () => {
    refuses(one({ oid: '1.2.3', der: '0500' }), 'extensions[0].critical must be true or false');
    refuses(
      one({ oid: '1.2.3', critical: false, der: '050000' }),
      "extensions[0].der must be one DER element in hex with a minimal tag and length (the extnValue's content), such as 0500 for NULL",
    );
  });

  test('usage lists', () => {
    refuses(one({ name: 'keyUsage', usages: [] }), 'extensions[0].usages must be a non-empty list');
    refuses(
      one({ name: 'keyUsage', usages: ['sign'] }),
      'extensions[0].usages[0] "sign" isn\'t allowed; use digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, cRLSign, encipherOnly, decipherOnly',
    );
    refuses(
      one({ name: 'extendedKeyUsage', usages: ['tls'] }),
      'extensions[0].usages[0] "tls" isn\'t allowed; use serverAuth, clientAuth, codeSigning, emailProtection, timeStamping, OCSPSigning, ipsecIKE, msCodeInd, msCodeCom, msCTLSign, msEFS, msSmartcardLogin, anyExtendedKeyUsage, or an object identifier',
    );
    refuses(
      one({ name: 'extendedKeyUsage', usages: ['serverAuth', '1.3.6.1.5.5.7.3.1'] }),
      'extensions[0].usages[1] "1.3.6.1.5.5.7.3.1" is listed twice',
    );
  });
});

describe('key.ts refusal texts', () => {
  test('checkKeyAlgorithm', () => {
    refuses(
      () => checkKeyAlgorithm(STEP, { algorithm: 'ED25519', bits: 2048 }),
      "bits doesn't apply to ED25519 keys; leave it out",
    );
    refuses(
      () => checkKeyAlgorithm(STEP, { algorithm: 'RSA', bits: 1024 }),
      'bits must be a whole number from 2048 to 16384, such as 3072',
    );
    refuses(() => checkKeyAlgorithm(STEP, { algorithm: 'EC', curve: 'P-224' }), 'curve must be P-256, P-384, P-521');
    refuses(
      () => checkKeyAlgorithm(STEP, { algorithm: 'DSA' }),
      'algorithm "DSA" isn\'t supported; use RSA, EC, ED25519, ML-DSA-44, ML-DSA-65, ML-DSA-87',
    );
  });

  test('checkPassphrase', () => {
    refuses(() => {
      checkPassphrase(STEP, 'passphrase', '');
    }, 'passphrase must be a non-empty string');
    refuses(() => {
      checkPassphrase(STEP, 'passphrase', 'a'.repeat(1025));
    }, 'passphrase is longer than 1024 bytes, more than OpenSSL reads; use a shorter one');
  });

  test('checkKeyReference', () => {
    const key = (value: unknown) => () => checkKeyReference(STEP, 'key', value);
    // a PrivateKeyInfo's shape (version, an AlgorithmIdentifier of Ed25519, an empty OCTET STRING), though not a key
    const block = (label: string) => `-----BEGIN ${label}-----\nMAwCAQAwBQYDK2VwBAA=\n-----END ${label}-----\n`;
    refuses(key({ pem: 'none' }), 'key.pem must be a private key in PEM form');
    refuses(
      key({ pem: `${block('PRIVATE KEY')}${block('EC PRIVATE KEY')}` }),
      'key.pem holds 2 private keys; give exactly one',
    );
    refuses(key({ pem: pbkdf2Key(2048n) }), 'key.pem is encrypted; give its passphrase as key.passphrase');
    refuses(
      key({ pem: block('PRIVATE KEY'), passphrase: 'secret' }),
      "key.pem isn't encrypted; leave key.passphrase out",
    );
    refuses(
      key({ pem: '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n', passphrase: 'secret' }),
      'key.pem has no END line for its private key; give the whole key',
    );
  });

  test('checkKeyReference with a key Node cannot read: its code only', () => {
    const caught = refusal(() =>
      checkKeyReference(STEP, 'key', {
        pem: '-----BEGIN PRIVATE KEY-----\nMAwCAQAwBQYDK2VwBAA=\n-----END PRIVATE KEY-----\n',
      }),
    );
    assert.equal(caught.cause, undefined);
    assert.equal(
      caught.reason,
      "key.pem couldn't be read as a private key (ERR_OSSL_UNSUPPORTED); give one private key in PEM form",
    );
  });

  test('chooseSignature', () => {
    const choose = (signature: SignatureOptions, key: PublicKeyDetails) => () => chooseSignature(STEP, signature, key);
    refuses(
      choose({ hash: 'sha256' }, { type: 'ed25519', details: {} }),
      'signature.hash applies only to RSA and EC keys, and this is a ed25519 key, which signs without a separate hash; leave signature.hash out',
    );
    refuses(
      choose({ hash: 'sha256' }, { type: undefined, details: {} }),
      'signature.hash applies only to RSA and EC keys, and this is another type, which signs without a separate hash; leave signature.hash out',
    );
    refuses(
      choose({ padding: 'pss' }, { type: 'ec', details: { namedCurve: 'prime256v1' } }),
      'signature.padding applies only to RSA keys, and this is a ec key; leave signature.padding out',
    );
    refuses(
      choose({ padding: 'pkcs1' }, { type: 'rsa-pss', details: { modulusLength: 2048 } }),
      "signature.padding 'pkcs1' can't be used with this RSA key, which is restricted to PSS signatures; leave signature.padding out, or use 'pss'",
    );
    refuses(
      choose(
        {},
        {
          type: 'rsa-pss',
          details: { modulusLength: 2048, hashAlgorithm: 'sha1', mgf1HashAlgorithm: 'sha1', saltLength: 20 },
        },
      ),
      "this RSA-PSS key is restricted to sha1 with MGF1 sha1 and a 20-byte salt, which isn't an encoding the CA/Browser Forum allows; use an RSA key, or one restricted to sha256, sha384 or sha512 for both with a salt as long as the hash",
    );
    refuses(
      choose({}, { type: 'rsa-pss', details: { modulusLength: 2048, hashAlgorithm: 'sha256' } }),
      "this RSA-PSS key is restricted to sha256 with MGF1 unknown and a unknown-byte salt, which isn't an encoding the CA/Browser Forum allows; use an RSA key, or one restricted to sha256, sha384 or sha512 for both with a salt as long as the hash",
    );
    refuses(
      choose(
        { hash: 'sha384' },
        {
          type: 'rsa-pss',
          details: { modulusLength: 2048, hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha256', saltLength: 32 },
        },
      ),
      "this RSA-PSS key is restricted to sha256; use signature.hash 'sha256', or leave it out",
    );
  });

  test('room for PSS in the key', () => {
    const choose = (signature: SignatureOptions, key: PublicKeyDetails) => () => chooseSignature(STEP, signature, key);
    refuses(
      choose({ padding: 'pss', hash: 'sha512' }, { type: 'rsa', details: { modulusLength: 1024 } }),
      'signature.hash sha512 is too long for PSS with this 1024-bit RSA key; use a shorter signature.hash, or a key of 2048 bits or more',
    );
    refuses(
      choose({ padding: 'pss' }, { type: 'rsa', details: { modulusLength: 512 } }),
      'this 512-bit RSA key is too small for PSS with sha256; use a key of 2048 bits or more',
    );
  });
});

describe('key-encryption.ts refusal texts', () => {
  const read = (pem: unknown) => () => readKeyBlock(STEP, 'key.pem', pem);
  const reexport =
    're-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase';
  const reencrypt = 're-encrypt it with openssl pkcs8 -topk8 -v2 aes-256-cbc';
  const notPem = (reason: string) => `key.pem's private key isn't PEM as OpenSSL writes it: ${reason}; ${reexport}`;
  const pbes2 = (kdf: Buffer, cipher = AES256_CBC) =>
    pem(seq(seq(oid(PBES2), seq(kdf, seq(oid(cipher), octets(Buffer.alloc(16))))), octets(Buffer.alloc(32))));

  test('the armour', () => {
    const key = pem(seq(integer(0n)), 'PRIVATE KEY');
    refuses(read(5), 'key.pem must be a private key in PEM form');
    refuses(read('-----BEGIN CERTIFICATE-----\n'), 'key.pem must be a private key in PEM form');
    refuses(
      read(`${'A'.repeat(254)}${key}`),
      'key.pem has a BEGIN line inside a line longer than 254 bytes; put each PEM block on lines of its own',
    );
    refuses(read(key + key), 'key.pem holds 2 private keys; give exactly one');
    refuses(
      read(pem(seq(integer(0n)), 'DSA PRIVATE KEY')),
      "key.pem holds a DSA PRIVATE KEY block, which can't be read here; give a PKCS#8 key (PRIVATE KEY or ENCRYPTED PRIVATE KEY), or an RSA or EC key, with each line on a line of its own",
    );
    refuses(
      read(key.trimEnd().replace(/\n/g, ' ')),
      "key.pem holds a block with a label, which can't be read here; give a PKCS#8 key (PRIVATE KEY or ENCRYPTED PRIVATE KEY), or an RSA or EC key, with each line on a line of its own",
    );
    refuses(
      read('-----BEGIN PRIVATE KEY-----\nMAMCAQA=\n'),
      'key.pem has no END line for its private key; give the whole key',
    );
    refuses(
      read(key.replace('KEY-----\n', 'KEY-----\x01\n')),
      notPem('its BEGIN or END line has more than the label between the dashes'),
    );
    refuses(read(key.replace('MAMCAQA=', 'A: b\n\nMAMCAQA=')), notPem('a PKCS#8 key has no header lines'));
    refuses(
      read(`${'#'.repeat(65_536)}\n${key}`),
      "key.pem is longer than the 65,536 bytes a private key's PEM can be; give the key alone, without other blocks around it",
    );
    const rsa = pem(seq(integer(0n)), 'RSA PRIVATE KEY');
    refuses(
      read(rsa.replace('MAMCAQA=', 'Proc-Type: 4,ENCRYPTED\n\nMAMCAQA=')),
      notPem('its only header lines can be Proc-Type: 4,ENCRYPTED and DEK-Info'),
    );
    refuses(
      read(key.replace('MAMCAQA=', 'MAMC\n\nAQA=')),
      notPem("its body has a blank line or a character that isn't base64"),
    );
    refuses(read(key.replace('MAMCAQA=', 'A'.repeat(80))), notPem('its body has a line longer than 76 characters'));
    refuses(
      read(key.replace('MAMCAQA=', 'MA==MCAQA=')),
      notPem('its base64 has padding before its end, or is cut short'),
    );
    refuses(read(key.replace('MAMCAQA=', 'MAMCAQAA')), notPem("its bytes aren't one whole DER value"));
    refuses(read(key), notPem("its bytes aren't a PrivateKeyInfo, as its label PRIVATE KEY says"));
    refuses(read(rsa), notPem("its bytes aren't an RSAPrivateKey, as its label RSA PRIVATE KEY says"));
    refuses(
      read(pem(seq(integer(0n)), 'EC PRIVATE KEY')),
      notPem("its bytes aren't an ECPrivateKey, as its label EC PRIVATE KEY says"),
    );
  });

  test('the key', () => {
    const supported = 'give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key';
    const privateKey = (algorithm: Buffer, key = octets(integer(1n))) =>
      pem(seq(integer(0n), algorithm, key), 'PRIVATE KEY');
    // keys that can't sign here are refused from their algorithm, before anything reads them
    refuses(
      read(privateKey(seq(oid('1.2.840.113549.1.3.1')))),
      `key.pem holds a DH key (1.2.840.113549.1.3.1), which can't be used here; ${supported}`,
    );
    refuses(
      read(privateKey(seq(oid('1.2.840.10046.2.1')))),
      `key.pem holds a X9.42 DH key (1.2.840.10046.2.1), which can't be used here; ${supported}`,
    );
    refuses(
      read(privateKey(seq(oid('1.2.840.10040.4.1')))),
      `key.pem holds a DSA key (1.2.840.10040.4.1), which can't be used here; ${supported}`,
    );
    refuses(
      read(privateKey(seq(oid('1.2.3.4')))),
      `key.pem holds a key of algorithm 1.2.3.4, which can't be used here; ${supported}`,
    );
    refuses(
      read(privateKey(seq(Buffer.from('1f0603550403', 'hex')))),
      notPem("its bytes aren't a PrivateKeyInfo, as its label PRIVATE KEY says"),
    );
    const rsa = (version: bigint, modulus = integer(3n)) =>
      seq(integer(version), modulus, ...Array.from({ length: 7 }, () => integer(3n)));
    refuses(
      read(privateKey(seq(oid('1.2.840.113549.1.1.1'), Buffer.from('0500', 'hex')), octets(seq(integer(0n))))),
      notPem("its RSA key isn't an RSAPrivateKey"),
    );
    refuses(
      read(pem(rsa(1n), 'RSA PRIVATE KEY')),
      "key.pem holds a multi-prime RSA key, which can't be used here; give an RSA key with two primes, as OpenSSL makes by default",
    );
    refuses(
      read(pem(rsa(0n, integer(2n ** 16384n)), 'RSA PRIVATE KEY')),
      'key.pem holds a 16,385-bit RSA key, more than the 16,384 bits that can be used here; give an RSA key of 16,384 bits or fewer',
    );
    refuses(
      read(privateKey(seq(oid('1.2.840.10045.2.1'), seq(integer(1n))))),
      "key.pem holds an EC key that gives its curve's numbers rather than its name, which can't be used here; give a key on P-256, P-384 or P-521",
    );
    refuses(read(privateKey(seq(oid('1.2.840.10045.2.1'), NULL))), notPem("its EC key doesn't name its curve"));
    const scalarKey = (scalar: Buffer) =>
      pem(seq(integer(1n), octets(scalar), tlv(0xa0, oid('1.2.840.10045.3.1.7'))), 'EC PRIVATE KEY');
    refuses(
      read(scalarKey(Buffer.alloc(32))),
      "key.pem holds an EC private key that isn't from 1 to one less than P-256's order, so it isn't a key on P-256; give a key generated on P-256, as openssl genpkey makes one",
    );
    refuses(
      read(scalarKey(Buffer.alloc(33, 1))),
      "key.pem holds an EC private key of 33 bytes, more than the 32 a P-256 key has, so it isn't a key on P-256; give a key generated on P-256, as openssl genpkey makes one",
    );
    refuses(
      read(pem(seq(integer(1n), octets(Buffer.alloc(32, 1))), 'EC PRIVATE KEY')),
      notPem("its EC key doesn't name its curve"),
    );
    refuses(
      read(privateKey(seq(oid('2.16.840.1.101.3.4.3.20'), NULL), octets(Buffer.alloc(32, 1)))),
      notPem('its SLH-DSA algorithm has parameters, which it never takes'),
    );
    refuses(
      read(privateKey(seq(oid('1.2.840.10045.2.1'), oid('1.3.132.0.10')))),
      "key.pem holds an EC key on the curve 1.3.132.0.10, which can't be used here; give a key on P-256, P-384 or P-521",
    );
    const ecKey = (curve: string) => octets(seq(integer(1n), octets(Buffer.alloc(32, 1)), tlv(0xa0, oid(curve))));
    refuses(
      read(privateKey(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), ecKey('1.3.132.0.34'))),
      notPem('its EC key names the curve 1.3.132.0.34 inside, and its algorithm names 1.2.840.10045.3.1.7'),
    );
    refuses(
      read(privateKey(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), octets(integer(1n)))),
      notPem("its EC key isn't an ECPrivateKey"),
    );
    refuses(
      read(pem(seq(integer(1n)), 'EC PRIVATE KEY')),
      notPem("its bytes aren't an ECPrivateKey, as its label EC PRIVATE KEY says"),
    );
    refuses(
      read(
        pem(seq(Buffer.from('02020000', 'hex'), ...Array.from({ length: 8 }, () => integer(3n))), 'RSA PRIVATE KEY'),
      ),
      notPem("its RSA key's version isn't 0, as a key with two primes has"),
    );
    refuses(() => {
      checkKeyDer(STEP, 'key.pem', 'pkcs8', 'bytes' as never);
    }, "key.pem's key must be DER as bytes (a Uint8Array), as readKeyBlock returns it");
    refuses(() => {
      checkKeyDer(STEP, 'key.pem', 'der' as never, new Uint8Array());
    }, "key.pem's key type must be pkcs8, pkcs1 or sec1, as readKeyBlock returns it");
  });

  test('openCheckedKey', () => {
    const open = (key: unknown) => () => openCheckedKey(STEP, 'ca.key', key as never);
    refuses(open(null), 'ca.key must be a key checkKeyReference returned; give its result as it is');
    // decrypted, but an INTEGER where the key should be: the same text as a wrong passphrase, with its own code
    const notAKey = pbkdf2Key(1n, { real: true, plaintext: integer(1n) });
    refuses(
      open(checkKeyReference(STEP, 'ca.key', { pem: notAKey, passphrase: PASSPHRASE })),
      "ca.key.pem couldn't be read with ca.key.passphrase (ERR_OSSL_ASN1_WRONG_TAG); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
    // a P-256 key whose public key is the point at infinity: node:crypto opens it, and can't write it
    const infinity = seq(
      integer(1n),
      octets(Buffer.alloc(32, 7)),
      tlv(0xa0, oid('1.2.840.10045.3.1.7')),
      tlv(0xa1, tlv(0x03, Buffer.from([0, 0]))),
    );
    refuses(
      open(checkKeyReference(STEP, 'ca.key', { pem: pem(infinity, 'EC PRIVATE KEY') })),
      "node:crypto opened ca.key.pem but can't write its key (ERR_OSSL_EC_INVALID_FORM), so it can't be used here; give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key as OpenSSL writes it",
    );
  });

  test('the cost', () => {
    refuses(
      read(pbes2(seq(oid(PBKDF2), seq(octets(Buffer.alloc(8)))))),
      `key.pem's encryption parameters can't be read; give the whole key, or ${reencrypt}`,
    );
    refuses(
      read(saltIterationsKey('1.2.840.113549.1.5.3', 2048n)),
      `key.pem is encrypted with a scheme that can't be read (1.2.840.113549.1.5.3); ${reencrypt}`,
    );
    refuses(
      read(pbkdf2Key(2048n, { keyLength: 64n })),
      `key.pem's encryption asks for a 64-byte key, and its cipher takes 32 bytes; ${reencrypt}`,
    );
    refuses(
      read(pbkdf2Key(2048n, { cipher: '1.3.111.2.1619.0.1.2' })),
      `key.pem is encrypted with a scheme that can't be read (1.3.111.2.1619.0.1.2); ${reencrypt}`,
    );
    refuses(
      read(pbkdf2Key(2_000_001n)),
      `key.pem's encryption asks for 2,000,001 iterations, more than the 2,000,000 that can be read in reasonable time; ${reencrypt}`,
    );
    refuses(
      read(pbkdf2Key(1_000_001n, { prf: 'sha512' })),
      `key.pem's encryption asks for 1,000,001 iterations of HMAC-SHA512, as much work as 4,000,004 of HMAC-SHA256 and more than the 4,000,000 that can be read in reasonable time; ${reencrypt}`,
    );
    refuses(
      read(saltIterationsKey('1.2.840.113549.1.12.1.3', 1_333_334n)),
      `key.pem's encryption asks for 1,333,334 iterations of the PKCS#12 SHA-1 derivation, as much work as 4,000,002 of HMAC-SHA256 and more than the 4,000,000 that can be read in reasonable time; ${reencrypt}`,
    );
    refuses(
      read(scryptKey(16384n, 0n, 1n)),
      `key.pem's scrypt encryption has N = 16,384, r = 0 and p = 1, and N must be a power of two above 1 and r and p at least 1; ${reencrypt}`,
    );
    refuses(
      read(scryptKey(16384n, 8n, 3n)),
      `key.pem's scrypt encryption asks for N × r × p = 393,216, more than the 262,144 that can be read in reasonable time; ${reencrypt}`,
    );
  });
});

describe('content.ts refusal texts', () => {
  test('checkValidity', () => {
    refuses(
      () => checkValidity(STEP, { notBefore: '2026-12-17T18:00:00Z', notAfter: '2026-12-17T18:00:00Z' }),
      'validity.notAfter must be later than validity.notBefore',
    );
    refuses(
      () => checkValidity(STEP, { notBefore: '2026-02-30T18:00:00Z', notAfter: '2027-12-17T18:00:00Z' }),
      'validity.notBefore must be a real UTC time to the second, such as 2026-12-17T18:00:00Z',
    );
  });

  test('checkSerialNumber', () => {
    refuses(
      () => checkSerialNumber(STEP, '00'),
      'serialNumber must be hex in whole bytes, above zero and at most 20 bytes as a positive integer, such as 0a1b2c; leave it out for a random one',
    );
  });

  test('onePem', () => {
    refuses(
      () => onePem(STEP, 'csr', 'not a csr', /^CERTIFICATE REQUEST$/, 'certificate request'),
      'csr must be one certificate request in PEM form, without other PEM blocks',
    );
  });

  test('checkChallengePassword', () => {
    refuses(() => {
      checkChallengePassword(STEP, 'é'.repeat(8193));
    }, 'attributes.challengePassword is longer than 16384 bytes as UTF-8; use a shorter one');
  });
});

describe('0.2 refusal texts', () => {
  test('attributes given as der', () => {
    const subject = (attribute: Record<string, unknown>) => () => {
      checkSubject(STEP, 'subject', [[attribute]]);
    };
    refuses(
      subject({ type: 'commonName', value: 'a', der: '0c0161' }),
      'subject[0][0] has der and a value or encoding; give the value as text, or der alone',
    );
    refuses(
      subject({ type: 'commonName', der: '0c02' }),
      'subject[0][0].der must be one DER element in hex with a minimal tag and length (the whole value), such as 0c0461626364',
    );
    refuses(
      subject({ type: 'commonName', der: '0500' }),
      "subject[0][0].der starts with byte 05, which isn't a type OpenSSL reads in a name; give the value as text",
    );
    refuses(
      subject({ type: 'commonName', der: '0c01ff' }),
      "subject[0][0].der starts with byte 0c, but its content isn't valid for that type; give valid content, in one piece",
    );
  });

  test('stringValueDer', () => {
    const der = (encoding: unknown, value: unknown) => () => stringValueDer(STEP, 'subject[0][0]', encoding, value);
    refuses(
      der('visible', 'a'),
      'subject[0][0].encoding must be utf8, printable, ia5, teletex, bmp, universal, numeric',
    );
    refuses(der('utf8', 1), 'subject[0][0].value must be a string');
    refuses(
      der('teletex', 'a\ud800'),
      "subject[0][0].value isn't well-formed Unicode (it holds a lone surrogate); remove it",
    );
    refuses(
      der('numeric', '\u0100'),
      'subject[0][0].value has a character beyond U+00FF, which encoding numeric holds as one octet each; use encoding utf8',
    );
    refuses(
      der('bmp', '\u{1f600}'),
      "subject[0][0].value has a character beyond U+FFFF, which a BMPString can't hold; use encoding utf8",
    );
  });

  test('raw names and otherName values', () => {
    const name = (value: unknown) => () => {
      checkGeneralName(STEP, 'names[0]', value);
    };
    refuses(
      name({ type: 'raw', der: '82' }),
      'names[0].der must be one DER element in hex with a minimal tag and length (the whole name, its tag included), such as 820b6578616d706c652e636f6d',
    );
    refuses(
      name({ type: 'raw', der: '0c0161' }),
      "names[0].der starts with tag 0c, which isn't a name's: use a0, 81, 82, a3, a4, a5, 86, 87 or 88 ([0] to [8], constructed where the form is)",
    );
    refuses(
      name({ type: 'otherName', oid: '1.2.3', value: { der: '0c' } }),
      'names[0].value.der must be one DER element in hex with a minimal tag and length (the value without its [0]), such as 0c0161',
    );
    refuses(
      name({ type: 'otherName', oid: '1.2.3', value: { der: 'a0030c0161' } }),
      'names[0].value.der starts with the [0] around the value; give only the value inside it, such as 0c0161',
    );
    refuses(
      name({ type: 'otherName', oid: '1.2.3', value: { permanentIdentifier: {} } }),
      'names[0].value.permanentIdentifier is the value of otherName 1.3.6.1.5.5.7.8.3 (RFC 4043), not of 1.2.3; use oid 1.3.6.1.5.5.7.8.3, or give the value as der',
    );
  });

  test('checkDerElement says why', () => {
    const der = (value: unknown) => () => {
      checkDerElement(STEP, 'x.der', value, 'the whole value', '0c0161');
    };
    refuses(
      der(`0483010000${'00'.repeat(65536)}`),
      'x.der is 65541 bytes, more than the 65536 one raw element may hold; give it in its typed form, or leave it out',
    );
    refuses(
      der('0000'),
      "x.der starts with universal tag 0, which no value has (BER's end-of-contents); give one DER element (the whole value), such as 0c0161",
    );
    refuses(
      der('0c02'),
      'x.der must be one DER element in hex with a minimal tag and length (the whole value), such as 0c0161',
    );
    refuses(
      der('2000'),
      "x.der starts with universal tag 0, which no value has (BER's end-of-contents); give one DER element (the whole value), such as 0c0161",
    );
    for (const value of ['0c0', 'zz', 5]) {
      refuses(der(value), 'x.der must be hex in whole bytes: one DER element (the whole value), such as 0c0161');
    }
  });

  test('a basicConstraints given as der that the CA-only rule cannot read', () => {
    refuses(() => {
      checkExtensions(
        STEP,
        'extensions',
        [
          { oid: '2.5.29.19', critical: true, der: '0500' },
          { name: 'inhibitAnyPolicy', skipCerts: 0 },
        ],
        'certificate',
      );
    }, "extensions[0] is basicConstraints as der that isn't a BasicConstraints, so extensions[1] (inhibitAnyPolicy, which only a CA certificate can have) can't be checked; give it as { name: 'basicConstraints', ca: true }");
  });

  test('converting a parse result', () => {
    const certificate: ParsedCertificate = {
      subject: [],
      validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' },
      extensions: [],
      ordering: 'asGiven',
      version: 3,
      serialNumber: '01',
      signatureAlgorithm: { scheme: 'pure', algorithm: 'ED25519' },
      issuer: [],
      publicKey: { algorithm: 'ED25519', der: '302a300506032b6570032100' + '00'.repeat(32) },
    };
    const csr: ParsedCsr = {
      subject: [],
      requestedExtensions: [],
      attributes: { other: [] },
      ordering: 'asGiven',
      version: 1,
      publicKey: certificate.publicKey,
      signatureAlgorithm: certificate.signatureAlgorithm,
    };
    /** Refused in step 'convert parse result' with exactly this reason */
    const converts = (run: () => unknown, reason: string) => {
      assert.throws(run, (error: unknown) => {
        assert.ok(error instanceof Refusal, String(error));
        assert.equal(error.message, `convert parse result: ${reason}`);
        return true;
      });
    };
    const sign = (changes: Record<string, unknown>) => () => signOptionsFrom({ ...certificate, ...changes });
    const make = (changes: Record<string, unknown>) => () => csrOptionsFrom({ ...csr, ...changes });
    converts(
      sign({ subjectUniqueId: '820100' }),
      "subjectUniqueId can't be signed again (RFC 5280 CAs never write it); remove it from the parse result to sign without it",
    );
    converts(
      sign({ version: 4 }),
      "version 4 can't be signed again: the signers write version 3; set version to 3 in the parse result to sign it as version 3",
    );
    converts(
      sign({ validity: { ...certificate.validity, notAfterDer: '170d3237303130313030303030305a' } }),
      "validity.notAfter is written in a form signing doesn't write (validity.notAfterDer); remove validity.notAfterDer from the parse result, and give validity.notAfter if it has none, to sign with it as signing writes it",
    );
    converts(
      sign({ days: 30 }),
      'parse result has no field "days"; the fields are subject, validity, extensions, ordering, version, versionDer, serialNumber, signatureAlgorithm, issuer, publicKey, issuerUniqueId, subjectUniqueId',
    );
    converts(sign({ subject: 'CN=x' }), 'subject must be a list');
    converts(
      sign({ subject: [[{ type: 1, value: 'a', encoding: 'utf8' }]] }),
      'subject[0][0].type must be a name or an object identifier',
    );
    converts(sign({ subject: [[{ type: 'commonName', der: 1 }]] }), 'subject[0][0].der must be hex');
    converts(sign({ extensions: [null] }), 'extensions[0] must be a plain object');
    converts(
      sign({ extensions: [{ name: 'keyUsage', critical: true, usages: [() => 0] }] }),
      'extensions[0] must be plain data (strings, numbers, lists and objects)',
    );
    converts(
      sign({ subject: undefined }),
      'parse result has no subject; give a ParsedCertificate as a reader returns it',
    );
    converts(
      make({ attributes: undefined }),
      'parse result has no attributes; give a ParsedCsr as a reader returns it',
    );
    converts(
      sign({ validity: { notAfter: '2027-01-01T00:00:00Z' } }),
      'validity.notBefore is missing; give the time to sign with',
    );
    converts(
      sign({ subject: [[{ type: 'commonName', value: 'a', der: '0c0161' }]] }),
      'subject[0][0] has der and a value or encoding; a parse result gives one of them, so remove one',
    );
    converts(
      sign({ extensions: [{ oid: '1.2.3', critical: false, der: '68656c6c6f' }] }),
      "extensions[0].der isn't one DER element of at most 65536 bytes, which signing writes (OpenSSL reads such bytes, so a parse result can hold them); remove it from the parse result to sign without it",
    );
    converts(
      sign({ extensions: [{ name: 'issuingDistributionPoint', critical: true }] }),
      `extensions[0].name "issuingDistributionPoint" isn't an extension a parse result names; use subjectAltName, keyUsage, extendedKeyUsage, basicConstraints, subjectKeyIdentifier, authorityKeyIdentifier, certificatePolicies, crlDistributionPoints, authorityInfoAccess, tlsFeature, nameConstraints, policyConstraints, inhibitAnyPolicy, microsoftTemplateInformation, microsoftTemplateName, microsoftApplicationPolicies, microsoftSid, ocspNoCheck, signedCertificateTimestamps, or { oid, critical, der }`,
    );
    converts(
      sign({ versionDer: '02' }),
      'parse result has version and versionDer; a reader gives one of them, so remove one',
    );
    converts(
      make({ version: 2 }),
      "version 2 can't be signed again: createCsr writes version 1 (PKCS #10); set version to 1 in the parse result to make it as version 1",
    );
    converts(
      sign({ validity: { notBefore: 5, notAfter: '2027-01-01T00:00:00Z' } }),
      'validity.notBefore must be a time such as 2026-12-17T18:00:00Z',
    );
    converts(
      sign({ extensions: [{ oid: 1, critical: true, der: '0500' }] }),
      'extensions[0].oid must be an object identifier',
    );
    converts(
      sign({ extensions: [{ name: 'keyUsage', usages: ['cRLSign'] }] }),
      'extensions[0].critical must be true or false',
    );
    converts(
      sign({
        extensions: [
          { name: 'subjectAltName', critical: false, names: [{ type: 'otherName', oid: '1.2.3', value: {} }] },
        ],
      }),
      'extensions[0].names[0].value must hold exactly one of utf8, ia5, printable, bmp, octetString, utcTime, generalizedTime, permanentIdentifier, der',
    );
    converts(
      sign({ version: undefined, versionDer: '0100000000000000' }),
      "version 0x0100000000000000 (as DER) can't be signed again: the signers write version 3; set version to 3 in the parse result to sign it as version 3",
    );
    converts(make({ attributes: { other: {} } }), 'attributes.other must be a list, empty when there are none');
    converts(
      make({ attributes: { other: [{ oid: '1.3.6.1.4.1.311.13.2.3', values: ['0c0161'] }] } }),
      "attributes.other[0] (1.3.6.1.4.1.311.13.2.3) is an attribute createCsr can't write; remove it from the parse result to make the CSR without it",
    );
    converts(
      make({ attributes: { challengePassword: 1, other: [] } }),
      'attributes.challengePassword must be a string',
    );
  });
});
