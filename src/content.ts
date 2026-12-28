import { randomBytes } from 'node:crypto';
import { Refusal } from './errors.ts';
import { checkChoice, checkFields, checkText, isAscii, isHex, isTime } from './checks.ts';
import { checkExtensions, type Extension, type ExtensionTarget } from './extensions.ts';
import type { KeyReference, SignatureOptions } from './key.ts';
import {
  PRINTABLE,
  checkSubject,
  isParsedEncoding,
  STRING_TAGS,
  orderSubject,
  type Ordering,
  type ParsedEncoding,
  type StringEncoding,
  type Subject,
} from './subject.ts';

/** When the certificate is valid: UTC times to the second, such as 2026-12-17T18:00:00Z */
export interface Validity {
  notBefore: string;
  notAfter: string;
}

/** What a certificate holds, whoever signs it */
export interface CertificateContent {
  /** issued as it is given: nothing is taken from the CSR but its public key */
  subject: Subject;
  validity: Validity;
  /** the certificate has exactly these: key identifiers too are added only where listed */
  extensions?: Extension[];
  /** 1 to 20 bytes in hex, positive; left out, 20 random bytes */
  serialNumber?: string;
  /** subject and extension order; default 'recommended' (subjectAltName names always keep their order) */
  ordering?: Ordering;
  /** default 'default' */
  stringEncoding?: StringEncoding;
  /** how the certificate is signed; left out, the signer's default for the signing key */
  signature?: SignatureOptions;
  signal?: AbortSignal;
}

export interface SignOptions extends CertificateContent {
  /** PEM; its signature is checked, and its public key is the only thing taken from it */
  csr: string;
  ca: {
    /** PEM */
    certificate: string;
    key: KeyReference;
  };
}

export interface SelfSignOptions extends CertificateContent {
  key: KeyReference;
}

/** The fields CertificateContent takes, so an operation can list them with its own */
export const CONTENT_OPTIONS: readonly string[] = [
  'subject',
  'validity',
  'extensions',
  'serialNumber',
  'ordering',
  'stringEncoding',
  'signature',
  'signal',
];

export interface CreateCsrOptions {
  key: KeyReference;
  subject: Subject;
  /** requested extensions */
  extensions?: Extension[];
  /** written as PrintableString or UTF8String, as stringEncoding decides for the subject, but for challengePasswordEncoding */
  attributes?: {
    /** a secret: never in a recipe or in error messages; at most 16384 bytes as UTF-8 */
    challengePassword?: string;
    /** the string type to write the challenge password as, when stringEncoding wouldn't choose it */
    challengePasswordEncoding?: ParsedEncoding;
    unstructuredName?: string;
  };
  /** subject and extension order; default 'recommended' (subjectAltName names always keep their order) */
  ordering?: Ordering;
  /** default 'default' */
  stringEncoding?: StringEncoding;
  /** how the CSR is signed; left out, the signer's default for the key */
  signature?: SignatureOptions;
  signal?: AbortSignal;
}

/** The fields CreateCsrOptions takes */
export const CSR_OPTIONS: readonly string[] = [
  'key',
  'subject',
  'extensions',
  'attributes',
  'ordering',
  'stringEncoding',
  'signature',
  'signal',
];

/** The options certificates and requests share, checked */
export interface Content {
  /** in the order it is issued */
  subject: Subject;
  extensions: Extension[];
  ordering: Ordering;
  stringEncoding: StringEncoding;
}

export function checkContent(step: string, fields: Record<string, unknown>, target: ExtensionTarget): Content {
  checkSubject(step, 'subject', fields.subject);
  const extensions = fields.extensions === undefined ? [] : fields.extensions;
  checkExtensions(step, 'extensions', extensions, target);
  const ordering = checkChoice(step, 'ordering', fields.ordering, ['recommended', 'asGiven'], 'recommended');
  const stringEncoding = checkChoice(
    step,
    'stringEncoding',
    fields.stringEncoding,
    ['default', 'printableWherePossible'],
    'default',
  );
  return { subject: orderSubject(fields.subject, ordering), extensions, ordering, stringEncoding };
}

/**
 * Both times as YYYYMMDDHHMMSSZ, which sort as text. RFC 5280 4.1.2.5: a year from 1950 to 2049 is issued as
 * UTCTime, any other as GeneralizedTime
 */
export interface CompactValidity {
  notBefore: string;
  notAfter: string;
}

export function checkValidity(step: string, value: unknown): CompactValidity {
  const validity = checkFields(step, 'validity', value, ['notBefore', 'notAfter']);
  const notBefore = checkTime(step, 'validity.notBefore', validity.notBefore);
  const notAfter = checkTime(step, 'validity.notAfter', validity.notAfter);
  if (notAfter <= notBefore) {
    throw new Refusal(step, 'validity.notAfter must be later than validity.notBefore');
  }
  return { notBefore, notAfter };
}

/** 2026-12-17T18:00:00Z as 20261217180000Z; RFC 5280 decides whether it is issued as UTCTime or GeneralizedTime */
export function checkTime(step: string, path: string, value: unknown): string {
  const compact =
    typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)
      ? value.replace(/[-:T]/g, '')
      : undefined;
  if (compact === undefined || !isTime(compact, 4)) {
    throw new Refusal(step, `${path} must be a real UTC time to the second, such as 2026-12-17T18:00:00Z`);
  }
  return compact;
}

/** RFC 5280 4.1.2.2: a serial number is at most 20 octets */
export const MAX_SERIAL_BYTES = 20;

/**
 * The serial number's value in hex, unsigned, without leading zero octets; left out, 20 random bytes below 0x80.
 * As DER INTEGER contents it needs a zero octet in front when its first byte is 0x80 or more: serialNumberContents.
 */
export function checkSerialNumber(step: string, serial: unknown): string {
  if (serial === undefined) {
    const bytes = randomBytes(MAX_SERIAL_BYTES);
    // positive and always 20 bytes long: the top bit clear, the one below it set
    bytes[0] = ((bytes[0] ?? 0) & 0x7f) | 0x40;
    return bytes.toString('hex');
  }
  const significant = positiveInteger(serial);
  if (significant === undefined) {
    throw new Refusal(
      step,
      'serialNumber must be hex in whole bytes, above zero and at most 20 bytes as a positive integer, such as 0a1b2c; leave it out for a random one',
    );
  }
  return significant;
}

/**
 * Hex naming a positive integer of at most 20 octets as DER writes it (a top bit set needs a zero octet in front), as
 * RFC 5280 limits serial numbers and CRL numbers; the hex without leading zero octets, or undefined
 */
export function positiveInteger(value: unknown): string | undefined {
  const significant = typeof value === 'string' && isHex(value) ? value.replace(/^(00)+/, '') : '';
  const digits = MAX_SERIAL_BYTES * 2;
  if (
    significant === '' ||
    significant.length > digits ||
    (significant.length === digits && /^[89a-f]/i.test(significant))
  ) {
    return undefined;
  }
  return significant;
}

/** A checked serial number as DER INTEGER contents: a zero octet in front when the first byte would read as negative */
export function serialNumberContents(serial: string): string {
  return /^[89a-f]/i.test(serial) ? `00${serial}` : serial;
}

/**
 * The one PEM block in the text. Text around it, such as `openssl x509 -text` prints, is left out. Any other block is
 * refused: a second certificate would be ignored, and a private key would end up in a recipe.
 */
export function onePem(step: string, path: string, value: unknown, label: RegExp, what: string): string {
  const begins = typeof value === 'string' ? [...value.matchAll(/-----BEGIN ([^-\r\n]+)-----/g)] : [];
  const [begin] = begins;
  if (typeof value === 'string' && begins.length === 1 && begin?.[1] !== undefined && label.test(begin[1])) {
    const end = `-----END ${begin[1]}-----`;
    const last = value.indexOf(end, begin.index);
    if (last !== -1) return `${value.slice(begin.index, last)}${end}\n`;
  }
  throw new Refusal(step, `${path} must be one ${what} in PEM form, without other PEM blocks`);
}

/** The fields of CreateCsrOptions' attributes */
export const CSR_ATTRIBUTE_OPTIONS: readonly string[] = [
  'challengePassword',
  'challengePasswordEncoding',
  'unstructuredName',
];

/**
 * The longest challenge password, in bytes as UTF-8. PKCS#9 says 255 characters, but SCEP servers hand out signed ones
 * of several thousand, and OpenSSL has no limit of its own. This one fits the environment variable
 * node-openssl-cert3 passes it in on every system, and the 64 KiB OpenSSL reads one into (ADR 0006 decision 6)
 */
export const MAX_CHALLENGE_PASSWORD_BYTES = 16384;

export function checkChallengePassword(step: string, value: unknown): asserts value is string {
  checkText(step, 'attributes.challengePassword', value);
  if (Buffer.byteLength(value, 'utf8') > MAX_CHALLENGE_PASSWORD_BYTES) {
    throw new Refusal(
      step,
      `attributes.challengePassword is longer than ${MAX_CHALLENGE_PASSWORD_BYTES} bytes as UTF-8; use a shorter one`,
    );
  }
}

/**
 * Whether the string type may hold the text, which is well-formed, by the rules OpenSSL writes it by. A reader gives a
 * string's characters whether or not its type allows them (readStringValue)
 */
export function holdsText(encoding: ParsedEncoding, text: string): boolean {
  switch (encoding) {
    case 'printable':
      return PRINTABLE.test(text);
    case 'numeric':
      return /^[0-9 ]*$/.test(text);
    case 'ia5':
      return isAscii(text);
    case 'teletex':
      return !/[\u0100-\uffff]/.test(text);
    case 'bmp':
      return !/[\uD800-\uDFFF]/.test(text);
    default:
      return true;
  }
}

/** Checks the string type asked for a challenge password checkChallengePassword took; a refusal never shows it */
export function checkChallengePasswordEncoding(
  step: string,
  value: string | undefined,
  encoding: unknown,
): asserts encoding is ParsedEncoding | undefined {
  const path = 'attributes.challengePasswordEncoding';
  if (encoding === undefined) return;
  if (!isParsedEncoding(encoding)) {
    throw new Refusal(step, `${path} must be ${Object.keys(STRING_TAGS).join(', ')}, or left out`);
  }
  if (value === undefined) {
    throw new Refusal(step, `${path} applies to challengePassword; leave it out without one`);
  }
  if (!holdsText(encoding, value)) {
    throw new Refusal(
      step,
      `attributes.challengePassword has characters its encoding ${encoding} can't hold; use challengePasswordEncoding utf8, or leave it out`,
    );
  }
}

/**
 * An INTEGER's value from its content in hex, as OpenSSL decodes it: two's complement. Throws a RangeError for content
 * OpenSSL refuses: empty, not hex, or with a needless leading 00 or ff octet.
 */
function readInteger(content: string, what: string): bigint {
  if (content === '' || !isHex(content)) throw new RangeError(`${what} is INTEGER content in hex, at least one octet`);
  const hex = content.toLowerCase();
  const first = parseInt(hex.slice(0, 2), 16);
  const second = hex.length > 2 ? parseInt(hex.slice(2, 4), 16) : undefined;
  if (second !== undefined && ((first === 0 && second < 0x80) || (first === 0xff && second >= 0x80))) {
    throw new RangeError(`${what} has a needless leading octet, which isn't DER and OpenSSL refuses`);
  }
  const value = BigInt(`0x${hex}`);
  return first < 0x80 ? value : value - (1n << BigInt(hex.length * 4));
}

/**
 * A serial number's text from its INTEGER content in hex, the one spelling both readers give: lowercase hex without
 * leading zero octets, as checkSerialNumber gives it, '00' for zero, and for a negative one (not DER, but OpenSSL reads
 * it) '-' and the magnitude, as OpenSSL prints it (ff is -01, ff7f is -81). Throws a RangeError for content OpenSSL
 * refuses: empty, not hex, or with a needless leading 00 or ff octet.
 */
export function serialText(content: string): string {
  const value = readInteger(content, 'a serial number');
  const magnitude = (value < 0n ? -value : value).toString(16);
  const digits = magnitude.length % 2 === 0 ? magnitude : `0${magnitude}`;
  return value < 0n ? `-${digits}` : digits;
}

/**
 * A certificate's version as people count it, from the version INTEGER's content in hex: the number plus one (1, 2
 * or 3 for the versions RFC 5280 defines; OpenSSL reads any). undefined when that isn't a safe integer, which a parse
 * result then gives as versionDer. Throws a RangeError for content OpenSSL refuses.
 */
export function readVersion(content: string): number | undefined {
  const version = readInteger(content, 'a version') + 1n;
  return version >= BigInt(Number.MIN_SAFE_INTEGER) && version <= BigInt(Number.MAX_SAFE_INTEGER)
    ? Number(version)
    : undefined;
}

/** A time a reader read: the moment as signing takes it, and whether it is written as signing writes it */
export interface ReadTime {
  /**
   * UTC to the second, such as 2026-12-17T18:00:00Z; an offset is applied and a fraction of a second dropped. Left
   * out where OpenSSL prints "Bad time value": the certificate is still read, but holds no moment
   */
  time?: string;
  /**
   * true when the field is what signing writes for that moment (RFC 5280 4.1.2.5): UTCTime YYMMDDHHMMSSZ for the
   * years 1950 to 2049, GeneralizedTime YYYYMMDDHHMMSSZ for any other
   */
  canonical: boolean;
}

const UTC_TIME = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$/;
const GENERALIZED_TIME = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(?:(\d{2})(?:\.\d+)?)?(Z|[+-]\d{4})$/;

/**
 * A validity time from its tag (0x17 UTCTime, 0x18 GeneralizedTime) and content in hex, read as OpenSSL 3.5 reads it
 * (ossl_asn1_time_to_tm): seconds optional, a GeneralizedTime fraction after the seconds, Z or an offset of up to
 * 12:59. A time OpenSSL prints as "Bad time value" (month 13, February 30, hour 24, second 60, a lowercase z, an offset
 * that moves it outside the years 1900 to 9999) comes back without a moment. Throws a RangeError only where OpenSSL
 * refuses the certificate as it decodes: a UTCTime shorter than 13 characters, a GeneralizedTime shorter than 15, or
 * another tag. A reader then fails the parse with UNREADABLE_INPUT.
 */
export function readTime(tag: number, content: string): ReadTime {
  if ((tag !== 0x17 && tag !== 0x18) || (content !== '' && !isHex(content))) {
    throw new RangeError('a validity time is a UTCTime (0x17) or GeneralizedTime (0x18) with its content in hex');
  }
  const utc = tag === 0x17;
  if (content.length / 2 < (utc ? 13 : 15)) {
    throw new RangeError(`a ${utc ? 'UTCTime' : 'GeneralizedTime'} this short is refused by OpenSSL`);
  }
  const text = Buffer.from(content, 'hex').toString('latin1');
  const time = momentOf(text, utc);
  const canonical =
    time !== undefined && (utc ? /^\d{12}Z$/.test(text) : /^\d{14}Z$/.test(text) && (time < '1950' || time >= '2050'));
  return time === undefined ? { canonical } : { time, canonical };
}

/** The moment `text` names, or undefined where OpenSSL prints "Bad time value" */
function momentOf(text: string, utc: boolean): string | undefined {
  const match = (utc ? UTC_TIME : GENERALIZED_TIME).exec(text);
  if (match === null) return undefined;
  const [, yearText = '', month = '', day = '', hour = '', minute = '', second = '00', zone = 'Z'] = match;
  const year = utc ? (Number(yearText) >= 50 ? 1900 : 2000) + Number(yearText) : Number(yearText);
  const [m, d, h, min, s] = [Number(month), Number(day), Number(hour), Number(minute), Number(second)];
  const offsetHours = zone === 'Z' ? 0 : Number(zone.slice(1, 3));
  const offsetMinutes = zone === 'Z' ? 0 : Number(zone.slice(3, 5));
  const daysInMonth = new Date(Date.UTC(2000, m, 0)).getUTCDate() - (m === 2 && !isLeapYear(year) ? 1 : 0);
  if (m < 1 || m > 12 || d < 1 || d > daysInMonth || h > 23 || min > 59 || s > 59) return undefined;
  if (offsetHours > 12 || offsetMinutes > 59) return undefined;
  const date = new Date(Date.UTC(2000, m - 1, d, h, min, s));
  date.setUTCFullYear(year);
  const offset = (zone.startsWith('-') ? -1 : 1) * (offsetHours * 60 + offsetMinutes);
  if (offset !== 0) {
    date.setTime(date.getTime() - offset * 60_000);
    // OpenSSL moves a time by its offset only within the years 1900 to 9999 (OPENSSL_gmtime_adj)
    if (date.getUTCFullYear() < 1900 || date.getUTCFullYear() > 9999) return undefined;
  }
  return `${String(date.getUTCFullYear()).padStart(4, '0')}-${date.toISOString().slice(5, 19)}Z`;
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}
