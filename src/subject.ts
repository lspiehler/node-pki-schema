import { Refusal } from './errors.ts';
import { checkAscii, checkDerElement, checkFields, checkText, isHex, isOid, shown } from './checks.ts';

/**
 * The subject attribute types known by name, in the CA/Browser Forum Baseline Requirements 7.1.4 order, which is
 * the order 'recommended' issues them in. Any other type is given as an object identifier.
 */
export const SUBJECT_TYPES = [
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
] as const;

export type SubjectType = (typeof SUBJECT_TYPES)[number];

/** One attribute: a text value, or der for a value that isn't text or that signing can't write as given */
export type Attribute = TextAttribute | DerAttribute;

export interface TextAttribute {
  /** a type from SUBJECT_TYPES, or an object identifier such as 2.5.4.97 */
  type: SubjectType | (string & {});
  value: string;
  /**
   * The string type to write this value as, when stringEncoding wouldn't choose it. OpenSSL sets it per attribute
   * type, so every attribute of one type in a certificate or request has to come out with the same one.
   */
  encoding?: AttributeEncoding;
}

export interface DerAttribute {
  /** a type from SUBJECT_TYPES, or an object identifier such as 2.5.4.97 */
  type: SubjectType | (string & {});
  /** the AttributeValue's full TLV in hex (DER), one every OpenSSL 3.5 reads in a name; issued byte for byte */
  der: string;
}

/** UTF8String, PrintableString or IA5String */
export type AttributeEncoding = 'utf8' | 'printable' | 'ia5';

/**
 * The string types a name's value may have, as OpenSSL reads them: the three signing writes, and TeletexString
 * (T61String), BMPString, UniversalString and NumericString, which a parse result also gives
 */
export type ParsedEncoding = AttributeEncoding | 'teletex' | 'bmp' | 'universal' | 'numeric';

/** Each string type's universal tag number */
export const STRING_TAGS: Readonly<Record<ParsedEncoding, number>> = {
  utf8: 12,
  printable: 19,
  ia5: 22,
  teletex: 20,
  bmp: 30,
  universal: 28,
  numeric: 18,
};

/** A relative distinguished name: usually one attribute, several for a multi-valued RDN (DER sorts them) */
export type Rdn = Attribute[];

/** An ordered list of RDNs; any type may repeat; an empty list is an empty subject */
export type Subject = Rdn[];

/** 'recommended' (the default) issues RDNs in the SUBJECT_TYPES order, 'asGiven' in the order given */
export type Ordering = 'recommended' | 'asGiven';

/**
 * 'default': PrintableString for countryName, jurisdictionCountryName, serialNumber and dnQualifier, IA5String for
 * domainComponent and emailAddress, UTF8String for the rest. 'printableWherePossible': PrintableString wherever the value allows it
 * (as AD CS issues), UTF8String otherwise.
 */
export type StringEncoding = 'default' | 'printableWherePossible';

const KNOWN = new Set<string>(SUBJECT_TYPES);

export interface SubjectLimits {
  min?: number;
  max?: number;
  characters?: 'printable' | 'ascii';
}

/** The named types, and LDAP's mail (rfc822Mailbox), which is given as an object identifier */
export type LimitedType = SubjectType | 'mail';

/**
 * What OpenSSL's string table allows for a type (crypto/asn1/a_strnid.c): sizes in characters, and the types whose
 * values must be PrintableString or ASCII (IA5String). Checked here, so a refusal names the option.
 */
export const SUBJECT_LIMITS: Partial<Record<LimitedType, SubjectLimits>> = {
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
};

/** The characters PrintableString allows (X.680) */
export const PRINTABLE = /^[A-Za-z0-9 '()+,\-./:=?]*$/;

/** Every named type's object identifier, so a type given as an identifier is treated the same */
export const SUBJECT_OIDS: Record<SubjectType, string> = {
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
};

const TYPES_BY_OID = new Map<string, LimitedType>([
  ...Object.entries(SUBJECT_OIDS).map(([type, oid]): [string, LimitedType] => [oid, type as SubjectType]),
  ['0.9.2342.19200300.100.1.3', 'mail'],
]);

/** An attribute type's object identifier, whichever way it was given */
export function attributeOid(type: string): string {
  return KNOWN.has(type) ? SUBJECT_OIDS[type as SubjectType] : type;
}

/**
 * The string type OpenSSL writes this value as without an encoding of its own; undefined for a type that isn't in
 * SUBJECT_TYPES, because OpenSSL has rules of its own for some (NumericString for 2.5.4.99)
 */
export function naturalEncoding(
  { type, value }: { type: string; value: string },
  encoding: StringEncoding,
): AttributeEncoding | undefined {
  if (!KNOWN.has(type) && !TYPES_BY_OID.has(type)) return undefined;
  const characters = limitsOf(type)?.characters;
  if (characters !== undefined) return characters === 'ascii' ? 'ia5' : 'printable';
  return encoding === 'printableWherePossible' && PRINTABLE.test(value) ? 'printable' : 'utf8';
}

function limitsOf(type: string): SubjectLimits | undefined {
  return SUBJECT_LIMITS[(TYPES_BY_OID.get(type) ?? type) as LimitedType];
}

function checkLimits(step: string, path: string, given: string, value: string): void {
  const type = TYPES_BY_OID.get(given) ?? given;
  const limits = limitsOf(given);
  if (limits === undefined) return;
  // OpenSSL counts characters (code points), not UTF-16 units
  const length = value.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, '_').length;
  if (limits.min !== undefined && limits.min === limits.max && length !== limits.min) {
    throw new Refusal(step, `${path} must be exactly ${limits.min} characters for ${type}`);
  }
  if (limits.max !== undefined && length > limits.max) {
    throw new Refusal(step, `${path} is ${length} characters; ${type} allows at most ${limits.max}`);
  }
  if (limits.characters === 'printable' && !PRINTABLE.test(value)) {
    throw new Refusal(
      step,
      `${path} must be a PrintableString for ${type}: letters, digits, space and ' ( ) + , - . / : = ?`,
    );
  }
  if (limits.characters === 'ascii') checkAscii(step, path, value, `${type} is an IA5String`);
}

const ENCODINGS: readonly AttributeEncoding[] = ['utf8', 'printable', 'ia5'];

/** Refuses an encoding the type never takes, or one that can't hold the value */
function checkEncoding(step: string, path: string, type: string, value: string, encoding: unknown): void {
  if (encoding === undefined) return;
  if (!(ENCODINGS as readonly unknown[]).includes(encoding)) {
    throw new Refusal(step, `${path}.encoding must be ${ENCODINGS.join(' or ')}`);
  }
  const characters = limitsOf(type)?.characters;
  const fixed = characters === undefined ? undefined : characters === 'ascii' ? 'ia5' : 'printable';
  if (fixed !== undefined && encoding !== fixed) {
    throw new Refusal(
      step,
      `${path}.encoding must be ${fixed}, the only string type ${TYPES_BY_OID.get(type) ?? type} takes; or leave it out`,
    );
  }
  if (encoding === 'printable' && !PRINTABLE.test(value)) {
    throw new Refusal(
      step,
      `${path}.value has characters a PrintableString can't hold; use encoding utf8, or only letters, digits, space and ' ( ) + , - . / : = ?`,
    );
  }
  if (encoding === 'ia5') checkAscii(step, `${path}.value`, value, 'its encoding is ia5');
}

/** Refuses anything that isn't a subject; `path` names it in messages, e.g. 'subject' */
export function checkSubject(step: string, path: string, subject: unknown): asserts subject is Subject {
  if (!Array.isArray(subject)) {
    throw new Refusal(step, `${path} must be a list of RDNs (an empty list is an empty subject)`);
  }
  subject.forEach((rdn: unknown, i) => {
    checkRdn(step, `${path}[${i}]`, rdn);
  });
}

/** Refuses anything that isn't one RDN: a non-empty list of attributes; `path` names it, e.g. 'subject[0]' */
export function checkRdn(step: string, path: string, rdn: unknown): asserts rdn is Rdn {
  if (!Array.isArray(rdn) || rdn.length === 0) {
    throw new Refusal(
      step,
      `${path} must be a non-empty list of attributes, such as [{ type: 'commonName', value: 'host01' }]`,
    );
  }
  rdn.forEach((attribute: unknown, j) => {
    checkAttribute(step, `${path}[${j}]`, attribute);
  });
}

/**
 * Refuses anything that isn't one attribute; `path` names it, e.g. subject[0][0]. A reader of certificates uses it
 * to tell whether a value it read can be signed again as text.
 */
export function checkAttribute(step: string, path: string, attribute: unknown): asserts attribute is Attribute {
  const { type, value, encoding, der } = checkFields(step, path, attribute, ['type', 'value', 'encoding', 'der']);
  if (typeof type !== 'string' || (!KNOWN.has(type) && !isOid(type))) {
    throw new Refusal(
      step,
      `${path}.type "${shown(type)}" isn't a known subject type; use one of ${SUBJECT_TYPES.join(', ')}, or an object identifier`,
    );
  }
  if (der !== undefined) {
    if (value !== undefined || encoding !== undefined) {
      throw new Refusal(step, `${path} has der and a value or encoding; give the value as text, or der alone`);
    }
    checkDerElement(step, `${path}.der`, der, 'the whole value', '0c0461626364');
    checkNameValue(step, `${path}.der`, der);
    return;
  }
  checkText(step, `${path}.value`, value);
  checkLimits(step, `${path}.value`, type, value);
  checkEncoding(step, path, type, value, encoding);
}

/**
 * Refuses a value that not every OpenSSL 3.5 reads in a name (nameValueForm, and hasCutZeroLength for 3.5.0 to 3.5.8):
 * it can't load a certificate or CSR with the value in its subject (ADR 0003 decision 25). `der` is one DER element.
 */
function checkNameValue(step: string, path: string, der: string): void {
  const identifier = parseInt(der.slice(0, 2), 16);
  if (nameValueForm(der) !== undefined) {
    // OpenSSL never looks into a SEQUENCE; any other constructed value is a string sent in pieces
    const bytes = Buffer.from(der, 'hex');
    if (identifier === 0x30 || !hasCutZeroLength(bytes, 0, bytes.length)) return;
  }
  // a universal tag, and for a SEQUENCE its constructed form, the only one it has
  const readable = identifier < 0x40 && NAME_VALUE_TAGS.has(identifier & 0x1f) && identifier !== 0x10;
  throw new Refusal(
    step,
    readable
      ? `${path} starts with byte ${der.slice(0, 2)}, but its content isn't valid for that type; give valid content, in one piece`
      : `${path} starts with byte ${der.slice(0, 2)}, which isn't a type OpenSSL reads in a name; give the value as text`,
  );
}

/**
 * The subject in the order it is issued: 'asGiven' keeps it, 'recommended' sorts the RDNs by SUBJECT_TYPES (stable).
 * The attributes within a multi-valued RDN keep the order given: a DER encoder sorts them, as a SET OF requires (OpenSSL
 * does), so a native signer must sort them by their encodings too.
 */
export function orderSubject(subject: Subject, ordering: Ordering): Subject {
  if (ordering === 'asGiven') return subject;
  // a loop, not Math.min(...list): spreading a very long RDN overflows the call stack
  const rank = (rdn: Rdn) =>
    rdn.reduce(
      (lowest, { type }) => Math.min(lowest, KNOWN.has(type) ? SUBJECT_TYPES.indexOf(type as SubjectType) : Infinity),
      Infinity,
    );
  return subject
    .map((rdn, index) => ({ rdn, index, rank: rank(rdn) }))
    .sort((a, b) => a.rank - b.rank || a.index - b.index)
    .map(({ rdn }) => rdn);
}

/** A DER length's octets */
function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const octets: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) octets.unshift(rest % 256);
  return Buffer.from([0x80 | octets.length, ...octets]);
}

// the string types whose octets are one character each, as OpenSSL reads them (ASN1_STRING_to_UTF8 reads each octet as
// U+0000 to U+00FF)
const ONE_OCTET = new Set<ParsedEncoding>(['printable', 'ia5', 'teletex', 'numeric']);

/** A name's value as a parse result gives it: text in one of the STRING_TAGS types, or the value's TLV as sent */
export type NameValue = { value: string; encoding: ParsedEncoding } | { der: string };

/**
 * The universal tag numbers OpenSSL 3.5 takes as a name's value (its DirectoryString-like ASN1_PRINTABLE, through
 * ASN1_tag2bit): BIT STRING, ObjectDescriptor, EXTERNAL, REAL, EMBEDDED PDV, UTF8String, RELATIVE-OID, TIME, 15,
 * SEQUENCE, NumericString, PrintableString, TeletexString, IA5String, UniversalString, CHARACTER STRING, BMPString
 */
const NAME_VALUE_TAGS: ReadonlySet<number> = new Set([3, 7, 8, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20, 22, 28, 29, 30]);

/** How deep OpenSSL follows a string sent in pieces inside pieces (ASN1_MAX_STRING_NEST) */
const MAX_STRING_NEST = 5;

interface Header {
  universal: boolean;
  constructed: boolean;
  tag: number;
  /** undefined for the indefinite form */
  length: number | undefined;
  /** the length is in the long form (0x81 and up) */
  longForm: boolean;
  /** where the content starts */
  start: number;
}

/**
 * One BER header at `offset`, read as OpenSSL's ASN1_get_object reads it: a tag number in the high form even when it
 * is below 31 or starts with an empty group, a length in any form (indefinite only for a constructed element), and a
 * definite length that fits in `end`. undefined where OpenSSL refuses it.
 */
function readHeader(bytes: Uint8Array, offset: number, end: number): Header | undefined {
  const at = (index: number): number | undefined => (index < end ? bytes[index] : undefined);
  const identifier = at(offset);
  if (identifier === undefined) return undefined;
  let next = offset + 1;
  let tag = identifier & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    let octet: number | undefined;
    do {
      octet = at(next++);
      if (octet === undefined || tag > 0x7fffffff >> 7) return undefined;
      tag = tag * 128 + (octet & 0x7f);
    } while ((octet & 0x80) !== 0);
  }
  const constructed = (identifier & 0x20) !== 0;
  const first = at(next++);
  if (first === undefined) return undefined;
  let length: number | undefined = first;
  if (first === 0x80) {
    if (!constructed) return undefined;
    length = undefined;
  } else if (first > 0x80) {
    let count = first & 0x7f;
    length = 0;
    while (count > 0 && at(next) === 0) {
      next++;
      count--;
    }
    if (count > 6) return undefined;
    for (; count > 0; count--) {
      const octet = at(next++);
      if (octet === undefined) return undefined;
      length = length * 256 + octet;
    }
  }
  if (length !== undefined && next + length > end) return undefined;
  return { universal: (identifier & 0xc0) === 0, constructed, tag, length, longForm: first > 0x80, start: next };
}

/** Whether the header is a zero length in the long form that ends right at `limit` (hasCutZeroLength) */
const endsCut = (header: Header, limit: number) => header.longForm && header.length === 0 && header.start === limit;

/** What collect finds in a string sent in pieces */
interface Pieces {
  /** the content of each primitive piece */
  contents: Uint8Array[];
  /** a piece's header endsCut */
  cut: boolean;
}

/**
 * The content of a string sent in pieces, joined as OpenSSL's asn1_collect joins it: each piece of any tag and class,
 * a constructed piece followed up to MAX_STRING_NEST deep, an indefinite one ended by end-of-contents octets. Adds what
 * it finds to `pieces`, and returns where reading stopped, or undefined where OpenSSL refuses.
 */
function collect(
  bytes: Uint8Array,
  offset: number,
  end: number,
  indefinite: boolean,
  depth: number,
  pieces: Pieces,
): number | undefined {
  let at = offset;
  while (at < end) {
    if (end - at >= 2 && bytes[at] === 0 && bytes[at + 1] === 0) {
      // end-of-contents ends an indefinite element; anywhere else OpenSSL refuses it
      return indefinite ? at + 2 : undefined;
    }
    const header = readHeader(bytes, at, end);
    if (header === undefined) return undefined;
    if (endsCut(header, end)) pieces.cut = true;
    if (header.constructed) {
      if (depth >= MAX_STRING_NEST) return undefined;
      const stop = header.length === undefined ? end : header.start + header.length;
      const after = collect(bytes, header.start, stop, header.length === undefined, depth + 1, pieces);
      if (after === undefined || (header.length !== undefined && after !== stop)) return undefined;
      at = after;
    } else {
      // a primitive piece always has a definite length (readHeader refuses the indefinite form for it)
      const stop = header.start + (header.length ?? 0);
      pieces.contents.push(bytes.subarray(header.start, stop));
      at = stop;
    }
  }
  return indefinite ? undefined : at;
}

/** Reads the pieces of the constructed string whose header is given, up to `limit` for an indefinite one (collect) */
function collectPieces(bytes: Uint8Array, header: Header, limit: number): Pieces & { end: number | undefined } {
  const pieces: Pieces = { contents: [], cut: false };
  const stop = header.length === undefined ? limit : header.start + header.length;
  const end = collect(bytes, header.start, stop, header.length === undefined, 0, pieces);
  return { ...pieces, end };
}

/**
 * Whether the string at `offset`, or a piece of it, has a zero length in the long form that ends right at its limit
 * (048100, 04820000, 2c030c8100): OpenSSL 3.5.0 to 3.5.8 ask for one more byte there (asn1_get_length) and refuse it,
 * and 3.5.9 reads it. The limit is `limit` for the string itself and the end of the element around it for a piece. A
 * piece of an indefinite element never reaches its limit, as end-of-contents octets follow it. Only for a string that
 * is readable otherwise: what is found in any other bytes means nothing.
 */
export function hasCutZeroLength(bytes: Uint8Array, offset: number, limit: number): boolean {
  const header = readHeader(bytes, offset, limit);
  if (header === undefined) return false;
  return endsCut(header, limit) || (header.constructed && collectPieces(bytes, header, limit).cut);
}

/**
 * Where an indefinite element whose content starts at `offset` ends, found as OpenSSL's asn1_find_end finds it for a
 * value it keeps as sent: each element's header read, a definite one skipped without looking in, an indefinite one
 * adding an end-of-contents to wait for, at any depth. Returns the offset after the last end-of-contents, or
 * undefined where OpenSSL refuses (a header it can't read, a primitive element of indefinite length, no end).
 */
function findEnd(bytes: Uint8Array, offset: number, end: number): number | undefined {
  let expected = 1;
  let at = offset;
  while (at < end) {
    if (end - at >= 2 && bytes[at] === 0 && bytes[at + 1] === 0) {
      at += 2;
      expected--;
      if (expected === 0) return at;
      continue;
    }
    const header = readHeader(bytes, at, end);
    if (header === undefined) return undefined;
    if (header.length === undefined) {
      expected++;
      at = header.start;
    } else {
      at = header.start + header.length;
    }
  }
  return undefined;
}

/**
 * A subject or issuer value from its whole TLV in hex as sent, read as OpenSSL 3.5 reads a name (ASN1_PRINTABLE, then
 * the canonical form X509_NAME keeps): undefined where OpenSSL refuses it. A tag number is taken as decoded, so the
 * high-tag form of a low number reads like the low form, and any number from 31 is refused.
 * - Text for a primitive UTF8, Numeric, Printable, Teletex, IA5, Universal or BMP string that readStringValue reads.
 * - der, the TLV as sent, for the other tags OpenSSL takes: a constructed SEQUENCE (kept as sent, never looked into), a
 *   string sent in pieces (joined as asn1_collect joins them, then held to its type's rule: whole characters, readable
 *   text, a BIT STRING's unused-bit count of at most 7), a BIT STRING, and ObjectDescriptor, EXTERNAL, REAL, EMBEDDED
 *   PDV, RELATIVE-OID, TIME, tag 15 and CHARACTER STRING, primitive or in pieces.
 * - undefined for any other tag or class, a primitive SEQUENCE, an empty BIT STRING or one whose first octet is over 7,
 *   a string readStringValue can't read, and BER OpenSSL refuses (pieces nested too deep, a missing end-of-contents).
 * In a subject or issuer undefined fails the parse (OpenSSL refuses the certificate); in a directory name inside an
 * extension it makes the name raw (OpenSSL reads the certificate). Checked against openssl x509 3.5.5 by the fixture
 * scripts/name-value-oracle.mjs writes. A long-form zero length at the end of its container is read, as 3.5.9 reads it
 * and 3.5.0 to 3.5.8 don't (hasCutZeroLength): signing refuses it.
 */
export function nameValueForm(value: string): NameValue | undefined {
  if (!isHex(value)) return undefined;
  const bytes = Buffer.from(value, 'hex');
  const header = readHeader(bytes, 0, bytes.length);
  if (header === undefined || !header.universal || !NAME_VALUE_TAGS.has(header.tag)) return undefined;
  const der = value.toLowerCase();
  if (header.tag === 16) {
    if (!header.constructed) return undefined;
    if (header.length !== undefined) return header.start + header.length === bytes.length ? { der } : undefined;
    // an indefinite SEQUENCE is kept as sent: it only has to end where the value ends
    return findEnd(bytes, header.start, bytes.length) === bytes.length ? { der } : undefined;
  }
  let content: Uint8Array;
  if (header.constructed) {
    const { contents, end } = collectPieces(bytes, header, bytes.length);
    if (end !== bytes.length) return undefined;
    content = Buffer.concat(contents);
  } else {
    if (header.start + (header.length ?? 0) !== bytes.length) return undefined;
    content = bytes.subarray(header.start);
  }
  if (header.tag === 3) {
    const unused = content[0];
    return unused === undefined || unused > 7 ? undefined : { der };
  }
  const encoding = (Object.keys(STRING_TAGS) as ParsedEncoding[]).find((each) => STRING_TAGS[each] === header.tag);
  if (encoding === undefined) return { der };
  let text: string;
  try {
    text = readStringValue(encoding, Buffer.from(content).toString('hex'));
  } catch {
    return undefined;
  }
  return header.constructed ? { der } : { value: text, encoding };
}

/** Whether `encoding` is one of the string types a parse result gives (STRING_TAGS) */
export function isParsedEncoding(encoding: unknown): encoding is ParsedEncoding {
  return typeof encoding === 'string' && Object.hasOwn(STRING_TAGS, encoding);
}

/**
 * A string value as a whole DER element in hex, the inverse of readStringValue: what signing issues for an attribute
 * whose value a parse result gave as text but signing can't write as text (another string type, or a value its checks
 * refuse). `path` names the attribute in a refusal.
 */
export function stringValueDer(step: string, path: string, encoding: unknown, value: unknown): string {
  if (!isParsedEncoding(encoding)) {
    throw new Refusal(step, `${path}.encoding must be ${Object.keys(STRING_TAGS).join(', ')}`);
  }
  if (typeof value !== 'string') throw new Refusal(step, `${path}.value must be a string`);
  if (!value.isWellFormed()) {
    throw new Refusal(step, `${path}.value isn't well-formed Unicode (it holds a lone surrogate); remove it`);
  }
  let content: Buffer;
  if (ONE_OCTET.has(encoding)) {
    // any UTF-16 unit above U+00FF
    if (/[\u0100-\uffff]/.test(value)) {
      throw new Refusal(
        step,
        `${path}.value has a character beyond U+00FF, which encoding ${encoding} holds as one octet each; use encoding utf8`,
      );
    }
    content = Buffer.from(value, 'latin1');
  } else if (encoding === 'bmp') {
    if (/[\uD800-\uDFFF]/.test(value)) {
      throw new Refusal(
        step,
        `${path}.value has a character beyond U+FFFF, which a BMPString can't hold; use encoding utf8`,
      );
    }
    content = Buffer.from(value, 'utf16le').swap16();
  } else if (encoding === 'universal') {
    const points = Array.from(value, (character) => character.codePointAt(0) ?? 0);
    content = Buffer.alloc(points.length * 4);
    points.forEach((point, i) => content.writeUInt32BE(point, i * 4));
  } else {
    content = Buffer.from(value, 'utf8');
  }
  return Buffer.concat([Buffer.from([STRING_TAGS[encoding]]), derLength(content.length), content]).toString('hex');
}

/**
 * A string value's text from its content octets in hex, as OpenSSL 3.5 makes it (ASN1_STRING_to_UTF8): one character
 * per octet for PrintableString, IA5String, TeletexString and NumericString, two octets per character for BMPString
 * (UCS-2, no surrogates), four for UniversalString. Throws a RangeError where OpenSSL 3.5 refuses the whole certificate
 * (checked with openssl x509 3.5.5): invalid UTF-8 (a surrogate, an overlong form, past U+10FFFF), a BMPString or
 * UniversalString of the wrong length, a surrogate in either (a BMPString surrogate pair too) or a code point past
 * U+10FFFF. In a subject or issuer a reader then fails the parse with UNREADABLE_INPUT, in a directory name inside an
 * extension it gives the name raw (nameValueForm); it never gives such a value as der. Also throws for
 * an encoding outside STRING_TAGS and for content that isn't hex in whole bytes.
 */
export function readStringValue(encoding: ParsedEncoding, content: string): string {
  if (!isParsedEncoding(encoding)) throw new RangeError(`${shown(encoding)} isn't a string type a name holds`);
  if (content !== '' && !isHex(content)) throw new RangeError('the content must be hex in whole bytes');
  const octets = Buffer.from(content, 'hex');
  if (ONE_OCTET.has(encoding)) return octets.toString('latin1');
  if (encoding === 'utf8') {
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(octets);
    } catch {
      throw new RangeError("the UTF8String isn't valid UTF-8");
    }
  }
  const width = encoding === 'bmp' ? 2 : 4;
  if (octets.length % width !== 0) throw new RangeError(`the ${encoding} string's length isn't a multiple of ${width}`);
  const points: number[] = [];
  for (let i = 0; i < octets.length; i += width) {
    points.push(width === 2 ? octets.readUInt16BE(i) : octets.readUInt32BE(i));
  }
  if (points.some((point) => (point >= 0xd800 && point <= 0xdfff) || point > 0x10ffff)) {
    throw new RangeError(`the ${encoding} string holds a surrogate or a code point past U+10FFFF`);
  }
  // one by one: spreading a long value into fromCodePoint overflows the call stack
  return points.map((point) => String.fromCodePoint(point)).join('');
}
