import { Refusal } from './errors.ts';
import { refusedFormDer } from './refused-forms.ts';
import { MAX_DER_BYTES, checkFields, isOneDerElement, shown, quoted } from './checks.ts';
import type { ParsedPublicKey, ParsedSignatureAlgorithm } from './algorithms.ts';
import type { NameConstraint } from './constraints.ts';
import {
  CSR_ATTRIBUTE_OPTIONS,
  holdsText,
  type CertificateContent,
  type CreateCsrOptions,
  type Validity,
} from './content.ts';
import { EXTENSION_OIDS, type ExtendedKeyUsage, type Extension, type KeyUsage, type TlsFeature } from './extensions.ts';
import type { AccessDescription, CrlReason, DistributionPoint } from './locations.ts';
import type { TemplateNameEncoding } from './microsoft.ts';
import { OTHER_NAME_KINDS, type GeneralName } from './names.ts';
import type { CertificatePolicy } from './policies.ts';
import {
  STRING_TAGS,
  SUBJECT_OIDS,
  attributeOid,
  checkAttribute,
  isParsedEncoding,
  stringValueDer,
  type Attribute,
  type AttributeEncoding,
  type DerAttribute,
  type ParsedEncoding,
  type Subject,
  type SubjectType,
} from './subject.ts';
import type { SignedCertificateTimestamp } from './timestamps.ts';

/**
 * One attribute as a parse result gives it: its type, and its value as nameValueForm gives it, text in one of the
 * STRING_TAGS types or der as sent (a BIT STRING, a SEQUENCE, a string sent in pieces). A value nameValueForm refuses
 * makes OpenSSL refuse a subject or issuer, so the parse fails, and makes a directory name come back raw. type is a
 * name from SUBJECT_TYPES where SUBJECT_OIDS has its identifier, otherwise the identifier.
 */
export type ParsedAttribute =
  { type: SubjectType | (string & {}); value: string; encoding: ParsedEncoding } | DerAttribute;

/** A relative distinguished name as read: its attributes in the order the certificate holds them (DER sorts them) */
export type ParsedRdn = ParsedAttribute[];

/** A subject or issuer as read: its RDNs in the order the certificate holds them; empty for an empty name */
export type ParsedSubject = ParsedRdn[];

/** A general name as read: the signing shape, with a directory name read as a ParsedSubject */
export type ParsedGeneralName = Exclude<GeneralName, { type: 'dirName' }> | { type: 'dirName'; value: ParsedSubject };

/** A name constraint as read: the signing shape, with a directory name read as a ParsedSubject */
export type ParsedNameConstraint =
  Exclude<NameConstraint, { type: 'dirName' }> | { type: 'dirName'; value: ParsedSubject };

export interface ParsedAccessDescription {
  /** 'caIssuers' or 'ocsp' where ACCESS_METHOD_OIDS has the identifier, otherwise the identifier */
  method: AccessDescription['method'];
  location: ParsedGeneralName;
}

export interface ParsedDistributionPoint {
  fullName?: ParsedGeneralName[];
  /** in ReasonFlags order */
  reasons?: CrlReason[];
  crlIssuer?: ParsedGeneralName[];
}

/**
 * An extension given as it is: der is the extnValue's content in hex. In a parse result it is whatever OpenSSL read,
 * which need not be one DER element (signOptionsFrom refuses one that isn't, as signing does)
 */
export interface RawExtension {
  oid: string;
  critical: boolean;
  der: string;
}

/**
 * One extension as a parse result gives it: the signing shape with critical always present and the defaults filled
 * in (basicConstraints' ca, a user notice's encoding when it has an explicitText, a template name's encoding). A part is
 * typed exactly when it passes its single-part check (once it is made signable, as signOptionsFrom does) and writing it
 * as ADR 0003's table says gives the bytes the certificate holds. A path length without ca true and a usage, policy or
 * TLS feature listed twice are typed too, though signing refuses them so: signOptionsFrom gives those as der (ADR 0006). Otherwise the smallest enclosing part with a raw form is raw,
 * holding the bytes as sent (an otherName's value, then the name, then the whole extension, a RawExtension).
 */
export type ParsedExtension =
  | { name: 'subjectAltName'; critical: boolean; names: ParsedGeneralName[] }
  /** in BIT STRING order, as KEY_USAGES lists them */
  | { name: 'keyUsage'; critical: boolean; usages: KeyUsage[] }
  /** names where EXTENDED_KEY_USAGE_OIDS has the identifier, otherwise identifiers, in the certificate's order */
  | { name: 'extendedKeyUsage'; critical: boolean; usages: (ExtendedKeyUsage | (string & {}))[] }
  | { name: 'basicConstraints'; critical: boolean; ca: boolean; pathLength?: number }
  /** in hex, lowercase */
  | { name: 'subjectKeyIdentifier'; critical: boolean; keyIdentifier: string }
  /** in hex, lowercase; one with an issuer or serial number comes back raw */
  | { name: 'authorityKeyIdentifier'; critical: boolean; keyIdentifier: string }
  | { name: 'certificatePolicies'; critical: boolean; policies: CertificatePolicy[] }
  | { name: 'crlDistributionPoints'; critical: boolean; points: ParsedDistributionPoint[] }
  | { name: 'authorityInfoAccess'; critical: boolean; access: ParsedAccessDescription[] }
  /** names where TLS_FEATURES has the number, otherwise numbers */
  | { name: 'tlsFeature'; critical: boolean; features: (TlsFeature | number)[] }
  | {
      name: 'nameConstraints';
      critical: boolean;
      permitted?: ParsedNameConstraint[];
      excluded?: ParsedNameConstraint[];
    }
  | { name: 'policyConstraints'; critical: boolean; requireExplicitPolicy?: number; inhibitPolicyMapping?: number }
  | { name: 'inhibitAnyPolicy'; critical: boolean; skipCerts: number }
  | {
      name: 'microsoftTemplateInformation';
      critical: boolean;
      template: string;
      majorVersion?: number;
      minorVersion?: number;
    }
  | { name: 'microsoftTemplateName'; critical: boolean; templateName: string; encoding: TemplateNameEncoding }
  | { name: 'microsoftApplicationPolicies'; critical: boolean; policies: CertificatePolicy[] }
  | { name: 'microsoftSid'; critical: boolean; sid: string }
  | { name: 'ocspNoCheck'; critical: boolean }
  | { name: 'signedCertificateTimestamps'; critical: boolean; timestamps: SignedCertificateTimestamp[] }
  | RawExtension;

/** A named extension of a parse result: one with a typed form, not a RawExtension */
export type NamedExtension = Exclude<ParsedExtension, RawExtension>;

/**
 * A general name as signing's checks should see it when a reader decides typed or raw (decision 5): every raw part (a
 * raw name, an otherName's der, a directory name attribute's der) replaced by a small stand-in, since the rules about
 * raw bytes (one DER element, its size, its tag) are signing's and never decide what a parse gives. An attribute's is a
 * value a name can hold, since checkAttribute refuses any other (decision 25). Never changes the name it is given.
 */
export function rawStandIn(name: ParsedGeneralName): ParsedGeneralName {
  if (name.type === 'raw') return { type: 'raw', der: '8200' };
  if (name.type === 'otherName' && 'der' in name.value) return { ...name, value: { der: '0500' } };
  if (name.type === 'dirName') {
    const value = name.value.map((rdn) =>
      rdn.map((attribute) => ('der' in attribute ? { ...attribute, der: '3000' } : attribute)),
    );
    return { ...name, value };
  }
  return name;
}

/**
 * The extension with every general name in it replaced by its stand-in (rawStandIn): what a reader gives
 * signingExtension and checkExtension to decide whether the extension is typed. Never changes the extension it is
 * given.
 */
export function withRawStandIns<T extends NamedExtension>(extension: T): T {
  const names = (list: ParsedGeneralName[]) => list.map(rawStandIn);
  const subtrees = (list: ParsedNameConstraint[]) =>
    list.map((given) => (given.type === 'dirName' ? (rawStandIn(given) as ParsedNameConstraint) : given));
  const given: NamedExtension = extension;
  switch (given.name) {
    case 'subjectAltName':
      return { ...given, names: names(given.names) } as T;
    case 'authorityInfoAccess':
      return { ...given, access: given.access.map((each) => ({ ...each, location: rawStandIn(each.location) })) } as T;
    case 'crlDistributionPoints':
      return {
        ...given,
        points: given.points.map((point) => ({
          ...point,
          ...(point.fullName === undefined ? {} : { fullName: names(point.fullName) }),
          ...(point.crlIssuer === undefined ? {} : { crlIssuer: names(point.crlIssuer) }),
        })),
      } as T;
    case 'nameConstraints':
      return {
        ...given,
        ...(given.permitted === undefined ? {} : { permitted: subtrees(given.permitted) }),
        ...(given.excluded === undefined ? {} : { excluded: subtrees(given.excluded) }),
      } as T;
    default:
      return extension;
  }
}

/**
 * A certificate as read from its DER. What signing takes (subject, validity, extensions, ordering) comes first, in the
 * same shapes, so signOptionsFrom turns it back into options that sign the same certificate.
 */
export interface ParsedCertificate {
  subject: ParsedSubject;
  validity: ParsedValidity;
  /** in the certificate's order */
  extensions: ParsedExtension[];
  /** a parse result keeps the certificate's order when it is signed again */
  ordering: 'asGiven';
  /**
   * As people count it (readVersion), the DER's number plus one: 1, 2 or 3 for the versions RFC 5280 defines, and
   * whatever else the certificate says (OpenSSL reads any, as "Unknown"), such as 4 or 0. Left out exactly when it isn't
   * a safe integer, and versionDer is there instead
   */
  version?: number;
  /** the version INTEGER's content in hex, given only when version can't hold it */
  versionDer?: string;
  /** as serialText writes it: lowercase hex without leading zero octets, '-' and the magnitude for a negative one */
  serialNumber: string;
  /** the signature field inside the signed part, which the signature covers */
  signatureAlgorithm: ParsedSignatureAlgorithm;
  issuer: ParsedSubject;
  publicKey: ParsedPublicKey;
  /** version 2 fields, which RFC 5280 CAs never write: the whole field in hex, its [1] tag included */
  issuerUniqueId?: string;
  /** the whole field in hex, its [2] tag included */
  subjectUniqueId?: string;
}

/**
 * When a certificate is valid: each time as signing takes it (readTime), and the field's whole TLV in hex when it isn't
 * written as signing would write that moment (an offset, a fraction of a second, no seconds, the wrong one of UTCTime
 * and GeneralizedTime). A time is left out exactly when OpenSSL reads the certificate but prints the time as "Bad time
 * value": then only its TLV is there.
 */
export interface ParsedValidity {
  notBefore?: Validity['notBefore'];
  notAfter?: Validity['notAfter'];
  notBeforeDer?: string;
  notAfterDer?: string;
}

/** CSR attribute identifiers, by the names a parse result uses */
export const CSR_ATTRIBUTE_OIDS = {
  challengePassword: '1.2.840.113549.1.9.7',
  unstructuredName: '1.2.840.113549.1.9.2',
  extensionRequest: '1.2.840.113549.1.9.14',
  microsoftExtensionRequest: '1.3.6.1.4.1.311.2.1.14',
} as const;

/**
 * A CSR's attributes as read. challengePassword and unstructuredName come back as text when the CSR has that
 * attribute once, with exactly one value, of one of the string types in STRING_TAGS, read by readStringValue, and
 * taken by checkChallengePassword or checkText, with the challenge password's string type beside it. Otherwise every copy
 * stays in other. The extension request the
 * extensions were read from isn't repeated in other, unless it has more than one value (OpenSSL reads only the first).
 */
export interface ParsedCsrAttributes {
  /** A SECRET: never log a parse result whole, never put it in an error or a recipe */
  challengePassword?: string;
  /**
   * the string type the challenge password was sent in, there exactly when challengePassword is. Its characters are
   * given whether or not that type allows them (a PrintableString with an underscore, which clients do send)
   */
  challengePasswordEncoding?: ParsedEncoding;
  unstructuredName?: string;
  /**
   * Every other attribute, in the CSR's order: values are each AttributeValue's full TLV in hex, an empty list for an
   * attribute with no value (OpenSSL reads such a CSR). An extension request used with more than one value is here
   * whole. It can hold a challenge password that wasn't typed, so it is a SECRET too
   */
  other: { oid: string; values: string[] }[];
}

/**
 * A CSR as read from its DER. Its challengePassword is a secret, so a result is never logged whole. Requested
 * extensions stay apart from what a certificate would hold: a caller decides on purpose what a request may set.
 */
export interface ParsedCsr {
  subject: ParsedSubject;
  /**
   * Read as OpenSSL 3.5 reads them (X509_REQ_get_extensions): the first PKCS #9 extension request, or when there is
   * none or it holds no extension, the first of Microsoft's. When the one used has no value, its value isn't a
   * SEQUENCE or its extensions can't be read, OpenSSL reads the CSR with no extensions: this is empty, Microsoft's
   * isn't looked at, and the attribute stays in attributes.other.
   */
  requestedExtensions: ParsedExtension[];
  /** which attribute requestedExtensions came from; left out when they are empty */
  requestedExtensionsFrom?: 'pkcs9' | 'microsoft';
  attributes: ParsedCsrAttributes;
  ordering: 'asGiven';
  /**
   * readVersion of the version INTEGER: 1 for the version PKCS #10 defines (the DER holds 0), and any other number as
   * it is (openssl req reads any). Left out exactly when it isn't a safe integer, and versionDer is there instead
   */
  version?: number;
  /** the version INTEGER's content in hex, given only when version can't hold it */
  versionDer?: string;
  publicKey: ParsedPublicKey;
  signatureAlgorithm: ParsedSignatureAlgorithm;
}

/** The content options signOptionsFrom gives */
export type ResignContent = Required<Pick<CertificateContent, 'subject' | 'validity' | 'extensions' | 'ordering'>>;

/** The content options csrOptionsFrom gives: everything createCsr takes but the key, signature and signal */
export type CsrContent = Required<Pick<CreateCsrOptions, 'subject' | 'extensions' | 'ordering'>> &
  Pick<CreateCsrOptions, 'attributes'>;

const STEP = 'convert parse result';

const SIGNING_ENCODINGS = new Set<ParsedEncoding>(['utf8', 'printable', 'ia5'] satisfies AttributeEncoding[]);

const KNOWN_OIDS = new Set(Object.values(SUBJECT_OIDS));

const CERTIFICATE_FIELDS = [
  'subject',
  'validity',
  'extensions',
  'ordering',
  'version',
  'versionDer',
  'serialNumber',
  'signatureAlgorithm',
  'issuer',
  'publicKey',
  'issuerUniqueId',
  'subjectUniqueId',
];

const CSR_FIELDS = [
  'subject',
  'requestedExtensions',
  'requestedExtensionsFrom',
  'attributes',
  'ordering',
  'version',
  'versionDer',
  'publicKey',
  'signatureAlgorithm',
];

/**
 * The string type each attribute type first has as text in what is being converted, so a later one of the same type
 * in another string type becomes der: node-openssl-cert3 writes every attribute of one type the same way, in the
 * subject and every directory name together
 */
type FirstEncodings = Map<string, AttributeEncoding>;

/**
 * The content options that sign the parsed certificate again: its subject, validity and extensions in their order,
 * subjectKeyIdentifier's value included. The serial number, issuer, public key, signature algorithm and the
 * authorityKeyIdentifier's value are left out (signing computes it from the CA it is given). A version 1 or 2
 * certificate is signed again as version 3, the one the signers write. Raw parts pass through as they are, and a
 * value signing can't write as text, or an extension it refuses only typed (refusedFormDer), becomes der, so the
 * certificate comes out the same. Refused, never dropped:
 * unique identifiers, validity times signing can't write as they are, a version outside 1 to 3, and a result that
 * isn't one. Never changes `parsed`.
 */
export function signOptionsFrom(parsed: ParsedCertificate): ResignContent {
  const fields = checkFields(STEP, 'parse result', parsed, CERTIFICATE_FIELDS, 'field');
  refuseMissing(fields, ['subject', 'validity', 'extensions'], 'ParsedCertificate');
  for (const field of ['issuerUniqueId', 'subjectUniqueId'] as const) {
    if (fields[field] !== undefined) {
      throw new Refusal(
        STEP,
        `${field} can't be signed again (RFC 5280 CAs never write it); remove it from the parse result to sign without it`,
      );
    }
  }
  refuseVersion(
    fields,
    [1, 2, 3],
    'the signers write version 3; set version to 3 in the parse result to sign it as version 3',
  );
  const validity = checkFields(
    STEP,
    'validity',
    fields.validity,
    ['notBefore', 'notAfter', 'notBeforeDer', 'notAfterDer'],
    'field',
  );
  for (const time of ['notBefore', 'notAfter'] as const) {
    if (validity[`${time}Der`] !== undefined) {
      throw new Refusal(
        STEP,
        `validity.${time} is written in a form signing doesn't write (validity.${time}Der); remove validity.${time}Der from the parse result, and give validity.${time} if it has none, to sign with it as signing writes it`,
      );
    }
    if (validity[time] === undefined) {
      throw new Refusal(STEP, `validity.${time} is missing; give the time to sign with`);
    }
    if (typeof validity[time] !== 'string') {
      throw new Refusal(STEP, `validity.${time} must be a time such as 2026-12-17T18:00:00Z`);
    }
  }
  const first: FirstEncodings = new Map();
  return {
    subject: signingSubject(fields.subject, 'subject', first),
    validity: { notBefore: validity.notBefore as string, notAfter: validity.notAfter as string },
    extensions: signingExtensions(fields.extensions, 'extensions', first),
    ordering: 'asGiven',
  };
}

/** Refuses a version outside `allowed`, a versionDer, and both at once */
function refuseVersion(fields: Record<string, unknown>, allowed: number[], fix: string): void {
  const { version, versionDer } = fields;
  if (version !== undefined && versionDer !== undefined) {
    throw new Refusal(STEP, 'parse result has version and versionDer; a reader gives one of them, so remove one');
  }
  const described = typeof versionDer === 'string' ? `0x${shown(versionDer)} (as DER)` : shown(version);
  if (typeof version !== 'number' || !allowed.includes(version)) {
    throw new Refusal(STEP, `version ${described} can't be signed again: ${fix}`);
  }
}

/** Refuses a parse result without one of `required`, as `{}` would be */
function refuseMissing(fields: Record<string, unknown>, required: string[], shape: string): void {
  const missing = required.find((field) => fields[field] === undefined);
  if (missing !== undefined) {
    throw new Refusal(STEP, `parse result has no ${missing}; give a ${shape} as a reader returns it`);
  }
}

/**
 * Refuses raw bytes a parse result can hold but signing can't write: a parse result holds what OpenSSL reads, which
 * may be BER, not one element, or longer than MAX_DER_BYTES
 */
function signableDer(der: unknown, path: string): string {
  if (typeof der !== 'string') throw new Refusal(STEP, `${path} must be hex`);
  if (!isOneDerElement(der)) {
    throw new Refusal(
      STEP,
      `${path} isn't one DER element of at most ${MAX_DER_BYTES} bytes, which signing writes (OpenSSL reads such bytes, so a parse result can hold them); remove it from the parse result to sign without it`,
    );
  }
  return der;
}

/**
 * The content options that make the parsed CSR's content again with createCsr: subject, requested extensions (written
 * as PKCS #9's extension request), challengePassword in the string type it was sent in, and unstructuredName. The string
 * type of unstructuredName follows createCsr's stringEncoding, and so does that of a challenge password with characters
 * its own type doesn't allow, which can't be written again: the content is the same, not every byte. An attribute
 * createCsr can't write is refused, never dropped. Never changes `parsed`.
 */
export function csrOptionsFrom(parsed: ParsedCsr): CsrContent {
  const fields = checkFields(STEP, 'parse result', parsed, CSR_FIELDS, 'field');
  refuseMissing(fields, ['subject', 'requestedExtensions', 'attributes'], 'ParsedCsr');
  refuseVersion(
    fields,
    [1],
    'createCsr writes version 1 (PKCS #10); set version to 1 in the parse result to make it as version 1',
  );
  const given = checkFields(STEP, 'attributes', fields.attributes, [...CSR_ATTRIBUTE_OPTIONS, 'other'], 'field');
  const { challengePassword, challengePasswordEncoding: encoding, unstructuredName, other } = given;
  if (!Array.isArray(other)) throw new Refusal(STEP, 'attributes.other must be a list, empty when there are none');
  if (other.length > 0) {
    const { oid } = (other[0] ?? {}) as { oid?: unknown };
    throw new Refusal(
      STEP,
      `attributes.other[0] (${shown(oid)}) is an attribute createCsr can't write; remove it from the parse result to make the CSR without it`,
    );
  }
  for (const [name, value] of [
    ['challengePassword', challengePassword],
    ['unstructuredName', unstructuredName],
  ] as const) {
    // never the value in the message: a challenge password is a secret
    if (value !== undefined && typeof value !== 'string')
      throw new Refusal(STEP, `attributes.${name} must be a string`);
  }
  if (encoding !== undefined && !isParsedEncoding(encoding)) {
    throw new Refusal(STEP, `attributes.challengePasswordEncoding must be ${Object.keys(STRING_TAGS).join(', ')}`);
  }
  if (encoding !== undefined && challengePassword === undefined) {
    throw new Refusal(
      STEP,
      'attributes.challengePasswordEncoding is the string type of challengePassword; leave it out without one',
    );
  }
  const password = challengePassword as string | undefined;
  const attributes = {
    ...(password === undefined ? {} : { challengePassword: password }),
    ...(password === undefined || encoding === undefined || !holdsText(encoding, password)
      ? {}
      : { challengePasswordEncoding: encoding }),
    ...(unstructuredName === undefined ? {} : { unstructuredName: unstructuredName as string }),
  };
  const first: FirstEncodings = new Map();
  return {
    subject: signingSubject(fields.subject, 'subject', first),
    extensions: signingExtensions(fields.requestedExtensions, 'requestedExtensions', first),
    ordering: 'asGiven',
    ...(Object.keys(attributes).length === 0 ? {} : { attributes }),
  };
}

/**
 * An attribute as signing takes it: text when its type is in SUBJECT_OIDS, signing writes that string type and its
 * checks take the value, so it is issued the same; der otherwise. Refuses an attribute that isn't one.
 */
export function signingAttribute(attribute: ParsedAttribute, path: string): Attribute {
  return toAttribute(attribute, path, new Map());
}

function toAttribute(attribute: unknown, path: string, first: FirstEncodings): Attribute {
  const fields = checkFields(STEP, path, attribute, ['type', 'value', 'encoding', 'der'], 'field');
  const { type, der, value, encoding } = fields;
  if (typeof type !== 'string') throw new Refusal(STEP, `${path}.type must be a name or an object identifier`);
  if (der !== undefined) {
    if (value !== undefined || encoding !== undefined) {
      throw new Refusal(
        STEP,
        `${path} has der and a value or encoding; a parse result gives one of them, so remove one`,
      );
    }
    return { type, der: signableDer(der, `${path}.der`) };
  }
  // stringValueDer refuses a value or encoding that isn't one
  const asDer = (): Attribute => ({ type, der: stringValueDer(STEP, path, encoding, value) });
  const oid = attributeOid(type);
  // a type outside SUBJECT_OIDS has string rules only OpenSSL's table knows (friendlyName is a BMPString), which the
  // libraries don't share, so only der signs it back the same in both
  if (
    typeof value !== 'string' ||
    typeof encoding !== 'string' ||
    !SIGNING_ENCODINGS.has(encoding as ParsedEncoding) ||
    !KNOWN_OIDS.has(oid)
  ) {
    return asDer();
  }
  const text = { type, value, encoding: encoding as AttributeEncoding };
  try {
    checkAttribute(STEP, path, text);
  } catch {
    // a Refusal: checkAttribute throws nothing else for the plain object made just above
    return asDer();
  }
  const before = first.get(oid);
  if (before === undefined) first.set(oid, text.encoding);
  else if (before !== text.encoding) return asDer();
  return text;
}

function list(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) throw new Refusal(STEP, `${path} must be a list`);
  return value;
}

function signingSubject(subject: unknown, path: string, first: FirstEncodings): Subject {
  return list(subject, path).map((rdn, i) =>
    list(rdn, `${path}[${i}]`).map((attribute, j) => toAttribute(attribute, `${path}[${i}][${j}]`, first)),
  );
}

/** A copy of plain data, refusing what isn't (a function, a symbol) */
function copy<T>(value: T, path: string): T {
  try {
    return structuredClone(value);
  } catch {
    // the clone error quotes the value it couldn't copy, so it is never kept as the cause
    throw new Refusal(STEP, `${path} must be plain data (strings, numbers, lists and objects)`);
  }
}

/** The fields of each general name form in a parse result */
function nameFields(type: unknown): string[] {
  if (type === 'raw') return ['type', 'der'];
  if (type === 'otherName') return ['type', 'oid', 'value'];
  return ['type', 'value'];
}

function signingName(name: unknown, path: string, first: FirstEncodings): GeneralName {
  const type = (name as { type?: unknown } | null)?.type;
  const { oid, value, der } = checkFields(STEP, path, name, nameFields(type), 'field');
  if (type === 'dirName') return { type: 'dirName', value: signingSubject(value, `${path}.value`, first) };
  if (type === 'raw') return { type: 'raw', der: signableDer(der, `${path}.der`) };
  if (type === 'otherName') {
    if (typeof oid !== 'string') throw new Refusal(STEP, `${path}.oid must be an object identifier`);
    const content = checkFields(STEP, `${path}.value`, value, [...OTHER_NAME_KINDS], 'field');
    const kinds = Object.keys(content);
    if (kinds.length !== 1) {
      throw new Refusal(STEP, `${path}.value must hold exactly one of ${OTHER_NAME_KINDS.join(', ')}`);
    }
    if (content.der !== undefined) {
      return { type: 'otherName', oid, value: { der: signableDer(content.der, `${path}.value.der`) } };
    }
  }
  return copy(name as GeneralName, path);
}

function signingNames(names: unknown, path: string, first: FirstEncodings): GeneralName[] {
  return list(names, path).map((name, i) => signingName(name, `${path}[${i}]`, first));
}

function signingConstraints(constraints: unknown, path: string, first: FirstEncodings): NameConstraint[] {
  return list(constraints, path).map((constraint, i) => {
    const at = `${path}[${i}]`;
    const { type, value } = checkFields(STEP, at, constraint, ['type', 'value'], 'field');
    return type === 'dirName'
      ? { type: 'dirName', value: signingSubject(value, `${at}.value`, first) }
      : copy(constraint as NameConstraint, at);
  });
}

function signingPoint(point: unknown, path: string, first: FirstEncodings): DistributionPoint {
  const { fullName, reasons, crlIssuer } = checkFields(
    STEP,
    path,
    point,
    ['fullName', 'reasons', 'crlIssuer'],
    'field',
  );
  return {
    ...(fullName === undefined ? {} : { fullName: signingNames(fullName, `${path}.fullName`, first) }),
    ...(reasons === undefined
      ? {}
      : { reasons: copy(list(reasons, `${path}.reasons`) as CrlReason[], `${path}.reasons`) }),
    ...(crlIssuer === undefined ? {} : { crlIssuer: signingNames(crlIssuer, `${path}.crlIssuer`, first) }),
  };
}

function signingExtensions(extensions: unknown, path: string, first: FirstEncodings): Extension[] {
  return list(extensions, path).map((extension, i) => toExtension(extension, `${path}[${i}]`, first));
}

type ParsedName = Exclude<ParsedExtension, RawExtension>['name'];

/** critical as a parse result always gives it: true or false */
function criticalOf(critical: unknown, path: string): boolean {
  if (typeof critical !== 'boolean') throw new Refusal(STEP, `${path}.critical must be true or false`);
  return critical;
}

/** The fields of each extension a parse result names, beside name and critical */
const EXTENSION_FIELDS: Readonly<Record<ParsedName, readonly string[]>> = {
  subjectAltName: ['names'],
  keyUsage: ['usages'],
  extendedKeyUsage: ['usages'],
  basicConstraints: ['ca', 'pathLength'],
  subjectKeyIdentifier: ['keyIdentifier'],
  authorityKeyIdentifier: ['keyIdentifier'],
  certificatePolicies: ['policies'],
  crlDistributionPoints: ['points'],
  authorityInfoAccess: ['access'],
  tlsFeature: ['features'],
  nameConstraints: ['permitted', 'excluded'],
  policyConstraints: ['requireExplicitPolicy', 'inhibitPolicyMapping'],
  inhibitAnyPolicy: ['skipCerts'],
  microsoftTemplateInformation: ['template', 'majorVersion', 'minorVersion'],
  microsoftTemplateName: ['templateName', 'encoding'],
  microsoftApplicationPolicies: ['policies'],
  microsoftSid: ['sid'],
  ocspNoCheck: [],
  signedCertificateTimestamps: ['timestamps'],
};

/** An extension as signing takes it; `path` names it in a refusal */
export function signingExtension(extension: ParsedExtension, path: string): Extension {
  return toExtension(extension, path, new Map());
}

function toExtension(given: unknown, path: string, first: FirstEncodings): Extension {
  if (typeof given !== 'object' || given === null || Array.isArray(given)) {
    throw new Refusal(STEP, `${path} must be a plain object`);
  }
  const extension = given as ParsedExtension;
  const { name } = extension as { name?: unknown };
  if (typeof name !== 'string') {
    const { oid, critical, der } = checkFields(STEP, path, given, ['oid', 'critical', 'der'], 'field');
    if (typeof oid !== 'string') throw new Refusal(STEP, `${path}.oid must be an object identifier`);
    return { oid, critical: criticalOf(critical, path), der: signableDer(der, `${path}.der`) };
  }
  const allowed = Object.hasOwn(EXTENSION_FIELDS, name) ? EXTENSION_FIELDS[name as ParsedName] : undefined;
  if (allowed === undefined) {
    throw new Refusal(
      STEP,
      `${path}.name ${quoted(name)} isn't an extension a parse result names; use ${Object.keys(EXTENSION_FIELDS).join(', ')}, or { oid, critical, der }`,
    );
  }
  checkFields(STEP, path, given, ['name', 'critical', ...allowed], 'field');
  const named = extension as Exclude<ParsedExtension, RawExtension>;
  const critical = criticalOf(named.critical, path);
  switch (named.name) {
    case 'subjectAltName':
      return { name: named.name, critical, names: signingNames(named.names, `${path}.names`, first) };
    // the CA's identifier follows the CA signing it, so signing computes it again
    case 'authorityKeyIdentifier':
      return { name: named.name, critical };
    case 'crlDistributionPoints':
      return {
        name: named.name,
        critical,
        points: list(named.points, `${path}.points`).map((point, i) =>
          signingPoint(point, `${path}.points[${i}]`, first),
        ),
      };
    case 'authorityInfoAccess':
      return {
        name: named.name,
        critical,
        access: list(named.access, `${path}.access`).map((description, i) => {
          const at = `${path}.access[${i}]`;
          const { method, location } = checkFields(STEP, at, description, ['method', 'location'], 'field');
          return { method: method as string, location: signingName(location, `${at}.location`, first) };
        }),
      };
    case 'nameConstraints':
      return {
        name: named.name,
        critical,
        ...(named.permitted === undefined
          ? {}
          : { permitted: signingConstraints(named.permitted, `${path}.permitted`, first) }),
        ...(named.excluded === undefined
          ? {}
          : { excluded: signingConstraints(named.excluded, `${path}.excluded`, first) }),
      };
    default: {
      // the rest hold no subjects: plain data, copied so the options never share objects with the parse result
      const copied = copy(named, path);
      const der = refusedFormDer(copied);
      return der === undefined ? copied : { oid: EXTENSION_OIDS[named.name], critical, der: signableDer(der, path) };
    }
  }
}
