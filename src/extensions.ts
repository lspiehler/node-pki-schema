import { Refusal } from './errors.ts';
import { checkDerElement, checkFields, checkOid, isHex, isOid, quoted } from './checks.ts';
import { checkAccess, checkPoints, type AccessDescription, type DistributionPoint } from './locations.ts';
import { checkNameConstraints, checkSkipCerts, type NameConstraint } from './constraints.ts';
import { checkSid, checkTemplateInformation, checkTemplateName, type TemplateNameEncoding } from './microsoft.ts';
import { checkGeneralNames, type GeneralName } from './names.ts';
import type { ParsedExtension } from './parsed.ts';
import { checkPolicies, type CertificatePolicy } from './policies.ts';
import type { Ordering, Subject } from './subject.ts';
import { checkTimestamps, type SignedCertificateTimestamp } from './timestamps.ts';

export const KEY_USAGES = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
] as const;

export type KeyUsage = (typeof KEY_USAGES)[number];

/** Extended key usages OpenSSL knows by name, and their object identifiers; any other is given as an identifier */
export const EXTENDED_KEY_USAGE_OIDS = {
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
} as const;

export const EXTENDED_KEY_USAGES = Object.keys(EXTENDED_KEY_USAGE_OIDS) as (keyof typeof EXTENDED_KEY_USAGE_OIDS)[];

export type ExtendedKeyUsage = keyof typeof EXTENDED_KEY_USAGE_OIDS;

/** An extended key usage's object identifier, or undefined for text that is neither a known name nor an identifier */
export function extendedKeyUsageOid(usage: string): string | undefined {
  if (Object.hasOwn(EXTENDED_KEY_USAGE_OIDS, usage)) return EXTENDED_KEY_USAGE_OIDS[usage as ExtendedKeyUsage];
  return isOid(usage) ? usage : undefined;
}

/**
 * One extension. Leaving critical out keeps the extension's default: subjectAltName is critical when the subject is
 * empty (RFC 5280 4.2.1.6), basicConstraints when ca is true (4.2.1.9), keyUsage (4.2.1.3), nameConstraints
 * (4.2.1.10), policyConstraints (4.2.1.11) and inhibitAnyPolicy (4.2.1.14) always, others never.
 */
export type Extension =
  | { name: 'subjectAltName'; critical?: boolean; names: GeneralName[] }
  | { name: 'keyUsage'; critical?: boolean; usages: KeyUsage[] }
  | { name: 'extendedKeyUsage'; critical?: boolean; usages: (ExtendedKeyUsage | (string & {}))[] }
  | { name: 'basicConstraints'; critical?: boolean; ca: boolean; pathLength?: number }
  /** keyIdentifier in hex; left out, OpenSSL computes it from the public key (SHA-1, RFC 5280 4.2.1.2) */
  | { name: 'subjectKeyIdentifier'; critical?: boolean; keyIdentifier?: string }
  /** keyIdentifier in hex; left out, the CA certificate's subjectKeyIdentifier. Only in certificates */
  | { name: 'authorityKeyIdentifier'; critical?: boolean; keyIdentifier?: string }
  | { name: 'certificatePolicies'; critical?: boolean; policies: CertificatePolicy[] }
  | { name: 'crlDistributionPoints'; critical?: boolean; points: DistributionPoint[] }
  | { name: 'authorityInfoAccess'; critical?: boolean; access: AccessDescription[] }
  /** TLS extensions the server must answer with (RFC 7633), by name or number; status_request is OCSP must-staple */
  | { name: 'tlsFeature'; critical?: boolean; features: (TlsFeature | number)[] }
  /** only in a CA certificate; at least one of permitted and excluded */
  | { name: 'nameConstraints'; critical?: boolean; permitted?: NameConstraint[]; excluded?: NameConstraint[] }
  /** only in a CA certificate; at least one of the two, each the number of certificates below before it applies */
  | { name: 'policyConstraints'; critical?: boolean; requireExplicitPolicy?: number; inhibitPolicyMapping?: number }
  /** only in a CA certificate: the number of certificates below this one in which anyPolicy still counts */
  | { name: 'inhibitAnyPolicy'; critical?: boolean; skipCerts: number }
  /**
   * the certificate template a certificate comes from, by its identifier (Microsoft, 1.3.6.1.4.1.311.21.7); a version
   * is a whole number from 0 to 4294967295, and minorVersion needs a majorVersion
   */
  | {
      name: 'microsoftTemplateInformation';
      critical?: boolean;
      template: string;
      majorVersion?: number;
      minorVersion?: number;
    }
  /** the certificate template by its name, as version 1 templates have it (Microsoft, 1.3.6.1.4.1.311.20.2); default 'bmp' */
  | { name: 'microsoftTemplateName'; critical?: boolean; templateName: string; encoding?: TemplateNameEncoding }
  /** what the certificate may be used for, as certificate policies (Microsoft, 1.3.6.1.4.1.311.21.10) */
  | { name: 'microsoftApplicationPolicies'; critical?: boolean; policies: CertificatePolicy[] }
  /** the security identifier of the account the certificate is for (Microsoft, 1.3.6.1.4.1.311.25.2) */
  | { name: 'microsoftSid'; critical?: boolean; sid: string }
  /** in an OCSP responder's certificate: don't ask whether it is revoked (RFC 6960 4.2.2.2.1) */
  | { name: 'ocspNoCheck'; critical?: boolean }
  /** proof that Certificate Transparency logs took the certificate (RFC 6962 3.3) */
  | { name: 'signedCertificateTimestamps'; critical?: boolean; timestamps: SignedCertificateTimestamp[] }
  /**
   * any other extension, or a named one as given (a parse result gives one this way when its typed form wouldn't
   * sign back to the same bytes): der is the extnValue's content in hex, one DER element, issued byte for byte
   */
  | { oid: string; critical: boolean; der: string };

/** The TLS features known by name, and their TLS extension numbers */
export const TLS_FEATURES = { status_request: 5, status_request_v2: 17 } as const;

export type TlsFeature = keyof typeof TLS_FEATURES;

/** Where the extensions go: a request can't name the key of the CA that will sign it */
export type ExtensionTarget = 'certificate' | 'request';

export type ExtensionName = Exclude<Extension, { oid: string }>['name'];

/** Each named extension's object identifier */
export const EXTENSION_OIDS: Record<ExtensionName, string> = {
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
};

/** The extensions RFC 5280 allows only in a CA certificate */
export const CA_ONLY_EXTENSIONS: readonly ExtensionName[] = [
  'nameConstraints',
  'policyConstraints',
  'inhibitAnyPolicy',
];

/**
 * The order 'recommended' issues extensions in: the identifiers first and subjectAltName last of those
 * node-openssl-cert2 and node-pki-signer name, as they issue them; then the ones they take as custom extensions, so a
 * certificate with one keeps its order; custom extensions after the named ones, in the order given.
 */
export const EXTENSION_ORDER = [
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
] as const;

export function checkExtensions(
  step: string,
  path: string,
  extensions: unknown,
  target: ExtensionTarget,
): asserts extensions is Extension[] {
  if (!Array.isArray(extensions)) {
    throw new Refusal(step, `${path} must be a list of extensions`);
  }
  const seen = new Set<string>();
  extensions.forEach((extension: unknown, i) => {
    const at = `${path}[${i}]`;
    if (target === 'request') refuseAuthority(step, at, extension);
    const oid = checkExtension(step, at, extension);
    if (seen.has(oid)) {
      throw new Refusal(step, `${at} is extension ${oid} again; list each extension once`);
    }
    seen.add(oid);
  });
  refuseCaOnly(step, path, extensions as Extension[]);
}

/**
 * An extension's name, whether it is given by name or as { oid, critical, der }; undefined for an extension this
 * version has no name for. A named extension may come under its identifier (a parse result gives one so), so a rule
 * about an extension never looks it up by name alone: it uses this, extensionOid or findExtension. All three take what
 * signing takes and what a parse result gives.
 */
export function extensionName(extension: Extension | ParsedExtension): ExtensionName | undefined {
  if ('name' in extension) return extension.name;
  return (Object.keys(EXTENSION_OIDS) as ExtensionName[]).find((name) => EXTENSION_OIDS[name] === extension.oid);
}

/** An extension's object identifier, either way it is given */
export function extensionOid(extension: Extension | ParsedExtension): string {
  return 'name' in extension ? EXTENSION_OIDS[extension.name] : extension.oid;
}

/** The first extension in the list that is `name`, given by name or under its identifier, and where it is */
export function findExtension<E extends Extension | ParsedExtension>(
  extensions: readonly E[],
  name: ExtensionName,
): { extension: E; index: number } | undefined {
  const index = extensions.findIndex((extension) => extensionName(extension) === name);
  const extension = extensions[index];
  return extension === undefined ? undefined : { extension, index };
}

/**
 * Whether a basicConstraints says the certificate is a CA's. One given as der is read as OpenSSL reads it (any
 * non-zero cA counts as true); undefined when the der isn't a BasicConstraints of DER lengths.
 */
export function isCaConstraint(extension: Extension): boolean | undefined {
  if (!('der' in extension)) return 'ca' in extension ? extension.ca : undefined;
  const bytes = /^[0-9a-f]*$/i.test(extension.der) ? Buffer.from(extension.der, 'hex') : Buffer.alloc(0);
  // SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }, all short lengths
  if (bytes[0] !== 0x30 || bytes[1] !== bytes.length - 2) return undefined;
  let offset = 2;
  let ca = false;
  if (bytes[offset] === 0x01) {
    if (bytes[offset + 1] !== 1 || bytes.length < offset + 3) return undefined;
    ca = bytes[offset + 2] !== 0;
    offset += 3;
  }
  if (bytes[offset] === 0x02) {
    const length = bytes[offset + 1] ?? 0;
    if (length === 0 || length > 0x7f) return undefined;
    offset += 2 + length;
  }
  return offset === bytes.length ? ca : undefined;
}

/** A CA-only extension needs basicConstraints with ca: true in the same list: verifiers don't check this */
function refuseCaOnly(step: string, path: string, extensions: Extension[]): void {
  const found = extensions
    .map((extension, index) => ({ name: extensionName(extension), index }))
    .find(({ name }) => name !== undefined && CA_ONLY_EXTENSIONS.includes(name));
  if (found?.name === undefined) return;
  const { name, index } = found;
  const constraint = findExtension(extensions, 'basicConstraints');
  const ca = constraint === undefined ? false : isCaConstraint(constraint.extension);
  if (ca === true) return;
  if (ca === undefined) {
    throw new Refusal(
      step,
      `${path}[${constraint?.index ?? 0}] is basicConstraints as der that isn't a BasicConstraints, so ${path}[${index}] (${name}, which only a CA certificate can have) can't be checked; give it as { name: 'basicConstraints', ca: true }`,
    );
  }
  throw new Refusal(
    step,
    `${path}[${index}] is ${name}, which only a CA certificate can have (RFC 5280); add { name: 'basicConstraints', ca: true }, or leave ${name} out`,
  );
}

/** However it is written: by name or under its identifier */
function refuseAuthority(step: string, path: string, extension: unknown): void {
  const { name, oid } = (extension ?? {}) as Record<string, unknown>;
  if (name === 'authorityKeyIdentifier' || oid === EXTENSION_OIDS.authorityKeyIdentifier) {
    throw new Refusal(
      step,
      `${path} authorityKeyIdentifier names the CA's key, so only a certificate can have it; leave it out of the CSR`,
    );
  }
}

/** The fields each extension takes; any other with a value is refused, never ignored (snapshot leaves out undefined) */
const FIELDS: Record<ExtensionName, string[]> = {
  subjectAltName: ['name', 'critical', 'names'],
  keyUsage: ['name', 'critical', 'usages'],
  extendedKeyUsage: ['name', 'critical', 'usages'],
  basicConstraints: ['name', 'critical', 'ca', 'pathLength'],
  subjectKeyIdentifier: ['name', 'critical', 'keyIdentifier'],
  authorityKeyIdentifier: ['name', 'critical', 'keyIdentifier'],
  certificatePolicies: ['name', 'critical', 'policies'],
  crlDistributionPoints: ['name', 'critical', 'points'],
  authorityInfoAccess: ['name', 'critical', 'access'],
  tlsFeature: ['name', 'critical', 'features'],
  nameConstraints: ['name', 'critical', 'permitted', 'excluded'],
  policyConstraints: ['name', 'critical', 'requireExplicitPolicy', 'inhibitPolicyMapping'],
  inhibitAnyPolicy: ['name', 'critical', 'skipCerts'],
  microsoftTemplateInformation: ['name', 'critical', 'template', 'majorVersion', 'minorVersion'],
  microsoftTemplateName: ['name', 'critical', 'templateName', 'encoding'],
  microsoftApplicationPolicies: ['name', 'critical', 'policies'],
  microsoftSid: ['name', 'critical', 'sid'],
  ocspNoCheck: ['name', 'critical'],
  signedCertificateTimestamps: ['name', 'critical', 'timestamps'],
};

/**
 * Checks one extension, alone, and returns its object identifier; checkExtensions also checks the list as a whole.
 * A reader of certificates uses it to tell whether an extension it read can be signed again in its typed form.
 */
export function checkExtension(step: string, path: string, extension: unknown): string {
  if (typeof extension !== 'object' || extension === null) {
    throw new Refusal(step, `${path} must be an object with a name, or an oid and der`);
  }
  const fields = extension as Record<string, unknown>;
  // an unknown name is refused below, with the names this version writes
  if (fields.name === undefined) checkFields(step, path, extension, ['oid', 'critical', 'der']);
  else if (typeof fields.name === 'string' && Object.hasOwn(FIELDS, fields.name)) {
    checkFields(step, path, extension, FIELDS[fields.name as ExtensionName]);
  }
  if (fields.critical !== undefined && typeof fields.critical !== 'boolean') {
    throw new Refusal(step, `${path}.critical must be true or false`);
  }
  if (fields.name === undefined) return checkCustom(step, path, fields);
  switch (fields.name) {
    case 'subjectAltName':
      checkGeneralNames(step, `${path}.names`, fields.names);
      refuseEmailKeywords(step, `${path}.names`, fields.names);
      break;
    case 'keyUsage':
      checkList(
        step,
        `${path}.usages`,
        fields.usages,
        (usage) => ((KEY_USAGES as readonly string[]).includes(usage) ? usage : undefined),
        KEY_USAGES.join(', '),
      );
      break;
    case 'extendedKeyUsage':
      checkList(
        step,
        `${path}.usages`,
        fields.usages,
        extendedKeyUsageOid,
        `${EXTENDED_KEY_USAGES.join(', ')}, or an object identifier`,
      );
      break;
    case 'basicConstraints':
      if (typeof fields.ca !== 'boolean') {
        throw new Refusal(step, `${path}.ca must be true or false`);
      }
      if (fields.pathLength !== undefined) {
        if (!Number.isSafeInteger(fields.pathLength) || (fields.pathLength as number) < 0) {
          throw new Refusal(step, `${path}.pathLength must be a whole number of 0 or more`);
        }
        if (!fields.ca) {
          throw new Refusal(step, `${path}.pathLength needs ca: true (RFC 5280 4.2.1.9)`);
        }
      }
      break;
    case 'subjectKeyIdentifier':
    case 'authorityKeyIdentifier':
      if (fields.keyIdentifier !== undefined && !isKeyIdentifier(fields.keyIdentifier)) {
        throw new Refusal(
          step,
          `${path}.keyIdentifier must be 1 to ${MAX_KEY_IDENTIFIER} bytes in hex, such as a1b2c3; leave it out to have it computed`,
        );
      }
      break;
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies':
      checkPolicies(step, `${path}.policies`, fields.policies);
      break;
    case 'crlDistributionPoints':
      checkPoints(step, `${path}.points`, fields.points);
      break;
    case 'authorityInfoAccess':
      checkAccess(step, `${path}.access`, fields.access);
      break;
    case 'tlsFeature':
      checkFeatures(step, `${path}.features`, fields.features);
      break;
    case 'nameConstraints':
      checkNameConstraints(step, path, fields);
      break;
    case 'policyConstraints':
      if (fields.requireExplicitPolicy === undefined && fields.inhibitPolicyMapping === undefined) {
        throw new Refusal(
          step,
          `${path} needs requireExplicitPolicy, inhibitPolicyMapping or both (RFC 5280 4.2.1.11)`,
        );
      }
      for (const field of ['requireExplicitPolicy', 'inhibitPolicyMapping'] as const) {
        if (fields[field] !== undefined) checkSkipCerts(step, `${path}.${field}`, fields[field]);
      }
      break;
    case 'inhibitAnyPolicy':
      checkSkipCerts(step, `${path}.skipCerts`, fields.skipCerts);
      break;
    case 'microsoftTemplateInformation':
      checkTemplateInformation(step, path, fields);
      break;
    case 'microsoftTemplateName':
      checkTemplateName(step, path, fields);
      break;
    case 'microsoftSid':
      checkSid(step, `${path}.sid`, fields.sid);
      break;
    case 'ocspNoCheck':
      break;
    case 'signedCertificateTimestamps':
      checkTimestamps(step, `${path}.timestamps`, fields.timestamps);
      break;
    default:
      throw new Refusal(
        step,
        `${path}.name ${quoted(fields.name)} isn't an extension this version writes; use ${Object.keys(EXTENSION_OIDS).join(', ')}, or { oid, critical, der }`,
      );
  }
  // the switch refused every other name
  return EXTENSION_OIDS[fields.name as ExtensionName];
}

/** In bytes: a short-form DER length, so the identifier fits one length octet with its header */
export const MAX_KEY_IDENTIFIER = 64;

/** 1 to MAX_KEY_IDENTIFIER bytes in hex */
export function isKeyIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value.length <= MAX_KEY_IDENTIFIER * 2 && isHex(value);
}

/**
 * OpenSSL reads these two email values in a subjectAltName as instructions to copy or move the subject's emailAddress.
 * Only there: in every other extension of a certificate or CRL it writes them as they are, so they are taken there
 * (ADR 0003 decision 24)
 */
function refuseEmailKeywords(step: string, path: string, names: readonly GeneralName[]): void {
  names.forEach((name, i) => {
    if (name.type === 'email' && (name.value === 'copy' || name.value === 'move')) {
      throw new Refusal(
        step,
        `${path}[${i}].value ${quoted(name.value)} is an OpenSSL keyword, not an address; give the email address itself`,
      );
    }
  });
}

function checkFeatures(step: string, path: string, features: unknown): void {
  const number = (feature: unknown) =>
    typeof feature === 'string' && Object.hasOwn(TLS_FEATURES, feature)
      ? TLS_FEATURES[feature as TlsFeature]
      : Number.isInteger(feature) && (feature as number) >= 0 && (feature as number) <= 65535
        ? (feature as number)
        : undefined;
  const numbers = Array.isArray(features) ? Array.from(features, number) : [];
  if (numbers.length === 0 || numbers.includes(undefined) || new Set(numbers).size !== numbers.length) {
    throw new Refusal(
      step,
      `${path} must be a non-empty list of different features: ${Object.keys(TLS_FEATURES).join(', ')}, or TLS extension numbers from 0 to 65535`,
    );
  }
}

function checkCustom(step: string, path: string, fields: Record<string, unknown>): string {
  checkOid(step, `${path}.oid`, fields.oid);
  if (typeof fields.critical !== 'boolean') {
    throw new Refusal(step, `${path}.critical must be true or false`);
  }
  checkDerElement(step, `${path}.der`, fields.der, "the extnValue's content", '0500 for NULL');
  return fields.oid;
}

/** Checks a list of names; `identify` returns an item's identity (its OID for usages) or undefined if unknown */
function checkList(
  step: string,
  path: string,
  list: unknown,
  identify: (item: string) => string | undefined,
  allowed: string,
): void {
  if (!Array.isArray(list) || list.length === 0) {
    throw new Refusal(step, `${path} must be a non-empty list`);
  }
  const seen = new Set<string>();
  list.forEach((item: unknown, i) => {
    const identity = typeof item === 'string' ? identify(item) : undefined;
    if (identity === undefined) {
      throw new Refusal(step, `${path}[${i}] ${quoted(item)} isn't allowed; use ${allowed}`);
    }
    if (seen.has(identity)) {
      throw new Refusal(step, `${path}[${i}] ${quoted(item)} is listed twice`);
    }
    seen.add(identity);
  });
}

/** An extension with its place in the caller's list, so a refusal names it where the caller put it */
export interface OrderedExtension {
  extension: Extension;
  index: number;
}

/**
 * The extensions in the order they are issued: 'asGiven' keeps the caller's order, 'recommended' sorts by
 * EXTENSION_ORDER (stable), with custom extensions after the named ones in the order given. A named extension given
 * as { oid, critical, der } is placed by its name.
 */
export function orderExtensions(extensions: Extension[], ordering: Ordering): OrderedExtension[] {
  const given = extensions.map((extension, index) => ({ extension, index }));
  if (ordering === 'asGiven') return given;
  // a named extension given under its identifier takes its name's place
  const rank = (extension: Extension) => {
    const name = extensionName(extension);
    return name === undefined ? EXTENSION_ORDER.length : EXTENSION_ORDER.indexOf(name);
  };
  return given.sort((a, b) => rank(a.extension) - rank(b.extension) || a.index - b.index);
}

/**
 * Whether an extension is critical when the caller leaves critical out: subjectAltName when the subject is empty,
 * basicConstraints when ca is true, and keyUsage and the CA constraints always
 */
export function defaultCritical(extension: Exclude<Extension, { oid: string }>, subject: Subject): boolean {
  switch (extension.name) {
    case 'subjectAltName':
      return subject.length === 0;
    case 'basicConstraints':
      return extension.ca;
    case 'keyUsage':
    case 'nameConstraints':
    case 'policyConstraints':
    case 'inhibitAnyPolicy':
      return true;
    default:
      return false;
  }
}
