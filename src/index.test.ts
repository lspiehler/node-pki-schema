import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import * as algorithms from './algorithms.ts';
import * as checks from './checks.ts';
import * as constraints from './constraints.ts';
import * as content from './content.ts';
import * as crl from './crl.ts';
import * as errors from './errors.ts';
import * as extensions from './extensions.ts';
import * as index from './index.ts';
import * as internal from './internal.ts';
import * as keyEncryption from './key-encryption.ts';
import * as key from './key.ts';
import * as locations from './locations.ts';
import * as microsoft from './microsoft.ts';
import * as names from './names.ts';
import * as parsed from './parsed.ts';
import * as policies from './policies.ts';
import * as refusedForms from './refused-forms.ts';
import * as subject from './subject.ts';
import * as timestamps from './timestamps.ts';

// The public names (ADR 0005). Removing or renaming one breaks consumers, so a change here is deliberate and goes in the
// changelog. internal.ts has no such list, since it promises nothing.
const PUBLIC_VALUES = [
  'CRL_REASONS',
  'CSR_ATTRIBUTE_OIDS',
  'CURVES',
  'CURVE_OIDS',
  'ERROR_CODES',
  'EXTENDED_KEY_USAGES',
  'EXTENDED_KEY_USAGE_OIDS',
  'EXTENSION_OIDS',
  'EXTENSION_ORDER',
  'GENERAL_NAME_TYPES',
  'HASHES',
  'KEY_USAGES',
  'OTHER_NAME_OIDS',
  'PADDINGS',
  'PARSE_STEPS',
  'PUBLIC_KEY_OIDS',
  'REVOCATION_REASONS',
  'Refusal',
  'SUBJECT_OIDS',
  'SUBJECT_TYPES',
  'TLS_FEATURES',
  'checkExtension',
  'checkExtensions',
  'checkKeyReference',
  'checkSubject',
  'checkValidity',
  'chooseSignature',
  'csrOptionsFrom',
  'extensionName',
  'extensionOid',
  'findExtension',
  'isAscii',
  'openCheckedKey',
  'orderSubject',
  'signOptionsFrom',
  'signatureAlgorithmIdentifier',
  'stringValueDer',
];
const PUBLIC_TYPES = [
  'AccessDescription',
  'Attribute',
  'AttributeEncoding',
  'CertificateContent',
  'CertificatePolicy',
  'CheckedKey',
  'CompactValidity',
  'CreateCrlOptions',
  'CreateCsrOptions',
  'CrlEntry',
  'CrlExtension',
  'CrlReason',
  'CsrContent',
  'DerAttribute',
  'DistributionPoint',
  'ErrorCode',
  'ExtendedKeyUsage',
  'Extension',
  'ExtensionName',
  'ExtensionTarget',
  'GeneralName',
  'GenerateKeyOptions',
  'Hash',
  'KeyAlgorithm',
  'KeyReference',
  'KeyType',
  'KeyUsage',
  'NameConstraint',
  'NameConstraints',
  'NamedExtension',
  'Ordering',
  'OtherNameValue',
  'Padding',
  'ParsedAccessDescription',
  'ParsedAttribute',
  'ParsedCertificate',
  'ParsedCsr',
  'ParsedCsrAttributes',
  'ParsedDistributionPoint',
  'ParsedEncoding',
  'ParsedExtension',
  'ParsedGeneralName',
  'ParsedNameConstraint',
  'ParsedPublicKey',
  'ParsedRdn',
  'ParsedSignatureAlgorithm',
  'ParsedSubject',
  'ParsedValidity',
  'PolicyQualifier',
  'PublicKeyAlgorithm',
  'PublicKeyDetails',
  'PublicKeyOptions',
  'PureAlgorithm',
  'RawExtension',
  'Rdn',
  'ResignContent',
  'RevocationReason',
  'SelfSignOptions',
  'SignOptions',
  'SignatureChoice',
  'SignatureOptions',
  'SignedCertificateTimestamp',
  'SlhDsaAlgorithm',
  'StringEncoding',
  'Subject',
  'SubjectType',
  'TemplateNameEncoding',
  'TextAttribute',
  'TlsFeature',
  'UserNotice',
  'Validity',
];

/** The names an entry point exports, read from its text, since types are gone once it runs */
function exportedBy(file: string): { values: string[]; types: string[] } {
  const values: string[] = [];
  const types: string[] = [];
  const text = readFileSync(new URL(file, import.meta.url), 'utf8').replace(/^\/\/.*$/gm, '');
  const rest = text.replace(/export (type )?\{([^}]*)\} from '[^']+';/g, (_, typesOnly: string | undefined, list) => {
    for (const name of String(list).split(',')) {
      const [, type, exported] = /^\s*(type )?(\w+)\s*$/.exec(name) ?? [];
      if (exported !== undefined) ((typesOnly ?? type) ? types : values).push(exported);
      else assert.equal(name.trim(), '', `${file} exports ${name.trim()} by its own name`);
    }
    return '';
  });
  // an export written another way (export *, a declaration) would go unseen
  assert.equal(rest.trim(), '', `${file} holds only lists of names`);
  return { values: values.sort(), types: types.sort() };
}

describe('the entry points', () => {
  test('node-pki-schema exports exactly the public names', () => {
    assert.deepEqual(exportedBy('./index.ts'), { values: PUBLIC_VALUES, types: PUBLIC_TYPES });
    assert.deepEqual(Object.keys(index).sort(), PUBLIC_VALUES);
  });

  test('node-pki-schema/internal exports no public name', () => {
    const { values, types } = exportedBy('./internal.ts');
    const known = new Set([...PUBLIC_VALUES, ...PUBLIC_TYPES]);
    assert.deepEqual(
      [...values, ...types].filter((name) => known.has(name)),
      [],
    );
  });

  test('together they export every value each module exports', () => {
    const modules = {
      algorithms,
      checks,
      constraints,
      content,
      crl,
      errors,
      extensions,
      key,
      keyEncryption,
      locations,
      microsoft,
      names,
      parsed,
      policies,
      refusedForms,
      subject,
      timestamps,
    };
    const both: Record<string, unknown> = { ...index, ...internal };
    for (const [name, module] of Object.entries(modules)) {
      for (const [exported, value] of Object.entries(module)) {
        assert.equal(both[exported], value, `${name}.${exported}`);
      }
    }
  });
});
