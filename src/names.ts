import { isIP } from 'node:net';
import { Refusal } from './errors.ts';
import { checkAscii, checkDerElement, checkFields, checkOid, checkText, isHex, isTime, quoted } from './checks.ts';
import { PRINTABLE, checkSubject, type Subject } from './subject.ts';

/**
 * The content of an otherName: a typed scalar, the permanent identifier's named shape (RFC 4043), or der for
 * anything else
 */
export type OtherNameValue =
  | { utf8: string }
  | { ia5: string }
  | { printable: string }
  | { bmp: string }
  /** hex */
  | { octetString: string }
  /** YYMMDDHHMMSSZ */
  | { utcTime: string }
  /** YYYYMMDDHHMMSSZ */
  | { generalizedTime: string }
  | { permanentIdentifier: { identifierValue?: string; assigner?: string } }
  /** the value's full TLV in hex (DER), without the [0] around it */
  | { der: string };

/** A general name (RFC 5280 4.2.1.6), as subjectAltName lists them */
export type GeneralName =
  | { type: 'dns'; value: string }
  | { type: 'ip'; value: string }
  | { type: 'email'; value: string }
  | { type: 'uri'; value: string }
  /** an object identifier */
  | { type: 'registeredId'; value: string }
  | { type: 'dirName'; value: Subject }
  | { type: 'otherName'; oid: string; value: OtherNameValue }
  /**
   * a whole GeneralName in hex (DER), its context tag included, issued byte for byte: for the forms with no shape
   * (x400Address, ediPartyName) and for a name a reader found that signing wouldn't write as it was
   */
  | { type: 'raw'; der: string };

/** The general name types, in the order refusals list them */
export const GENERAL_NAME_TYPES: readonly GeneralName['type'][] = [
  'dns',
  'ip',
  'email',
  'uri',
  'registeredId',
  'dirName',
  'otherName',
  'raw',
];

/** The kinds of content an otherName takes, in the order refusals list them */
export const OTHER_NAME_KINDS = [
  'utf8',
  'ia5',
  'printable',
  'bmp',
  'octetString',
  'utcTime',
  'generalizedTime',
  'permanentIdentifier',
  'der',
] as const;

/**
 * otherName types known by name, and their object identifiers, so both readers and anyone showing a name call them
 * alike. A name's value kind comes from its content, not from this table.
 */
export const OTHER_NAME_OIDS = {
  userPrincipalName: '1.3.6.1.4.1.311.20.2.3',
  permanentIdentifier: '1.3.6.1.5.5.7.8.3',
  hardwareModuleName: '1.3.6.1.5.5.7.8.4',
  xmppAddr: '1.3.6.1.5.5.7.8.5',
  srvName: '1.3.6.1.5.5.7.8.7',
  smtpUtf8Mailbox: '1.3.6.1.5.5.7.8.9',
  microsoftSid: '1.3.6.1.4.1.311.25.2.1',
} as const;

/**
 * The identifier octet of each GeneralName form (RFC 5280 4.2.1.6): otherName [0], rfc822Name [1], dNSName [2],
 * x400Address [3], directoryName [4], ediPartyName [5], URI [6], iPAddress [7] and registeredID [8], constructed where
 * the form is
 */
const GENERAL_NAME_TAGS = new Set([0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88]);

export function checkGeneralNames(step: string, path: string, names: unknown): asserts names is GeneralName[] {
  if (!Array.isArray(names) || names.length === 0) {
    throw new Refusal(
      step,
      `${path} must be a non-empty list of names, such as [{ type: 'dns', value: 'host01.example.com' }]`,
    );
  }
  names.forEach((name: unknown, i) => {
    checkGeneralName(step, `${path}[${i}]`, name);
  });
}

export function checkGeneralName(step: string, path: string, name: unknown): asserts name is GeneralName {
  if ((name as { type?: unknown } | null)?.type === 'raw') {
    const { der } = checkFields(step, path, name, ['type', 'der']);
    checkDerElement(step, `${path}.der`, der, 'the whole name, its tag included', '820b6578616d706c652e636f6d');
    if (!GENERAL_NAME_TAGS.has(parseInt(der.slice(0, 2), 16))) {
      throw new Refusal(
        step,
        `${path}.der starts with tag ${der.slice(0, 2)}, which isn't a name's: use a0, 81, 82, a3, a4, a5, 86, 87 or 88 ([0] to [8], constructed where the form is)`,
      );
    }
    return;
  }
  const fields = checkFields(step, path, name, ['type', 'oid', 'value']);
  const { type, value } = fields;
  if (type !== 'otherName' && fields.oid !== undefined) {
    throw new Refusal(step, `${path} has no option "oid"; only otherName names take one`);
  }
  switch (type) {
    case 'dns':
    case 'email':
    case 'uri':
      checkText(step, `${path}.value`, value);
      checkAscii(
        step,
        `${path}.value`,
        value,
        type === 'dns' ? 'write an internationalized domain name in its xn-- (punycode) form' : 'it is an IA5String',
      );
      return;
    case 'ip':
      // a zone ID (fe80::1%eth0) is local to one host and can't be encoded
      if (typeof value !== 'string' || isIP(value) === 0 || value.includes('%')) {
        throw new Refusal(step, `${path}.value must be an IPv4 or IPv6 address, such as 192.0.2.1 or 2001:db8::1`);
      }
      return;
    case 'registeredId':
      checkOid(step, `${path}.value`, value);
      return;
    case 'dirName':
      checkSubject(step, `${path}.value`, value);
      if (value.length === 0) {
        throw new Refusal(step, `${path}.value must hold at least one RDN`);
      }
      return;
    case 'otherName':
      checkOid(step, `${path}.oid`, fields.oid);
      checkOtherNameValue(step, `${path}.value`, value, fields.oid);
      return;
    default:
      throw new Refusal(step, `${path}.type ${quoted(type)} isn't a name type; use ${GENERAL_NAME_TYPES.join(', ')}`);
  }
}

function checkOtherNameValue(step: string, path: string, value: unknown, oid: string): void {
  const kinds: readonly string[] = OTHER_NAME_KINDS;
  const keys = typeof value === 'object' && value !== null && !Array.isArray(value) ? Object.keys(value) : [];
  const kind = keys[0];
  if (keys.length !== 1 || kind === undefined || !kinds.includes(kind)) {
    throw new Refusal(
      step,
      `${path} must be an object with one of ${kinds.join(', ')}, such as { utf8: 'user@example.com' }`,
    );
  }
  const content = (value as Record<string, unknown>)[kind];
  const at = `${path}.${kind}`;
  switch (kind) {
    case 'ia5':
      checkText(step, at, content);
      checkAscii(step, at, content, 'it is an IA5String');
      return;
    case 'printable':
      if (typeof content !== 'string' || content === '' || !PRINTABLE.test(content)) {
        throw new Refusal(
          step,
          `${at} must be a non-empty PrintableString: letters, digits, space and ' ( ) + , - . / : = ?`,
        );
      }
      return;
    case 'octetString':
      if (typeof content !== 'string' || !isHex(content)) {
        throw new Refusal(step, `${at} must be hex with an even number of digits, such as 0102`);
      }
      return;
    case 'utcTime':
      if (typeof content !== 'string' || !isTime(content, 2)) {
        throw new Refusal(step, `${at} must be a real UTC time as YYMMDDHHMMSSZ, such as 261207120000Z`);
      }
      return;
    case 'generalizedTime':
      if (typeof content !== 'string' || !isTime(content, 4)) {
        throw new Refusal(step, `${at} must be a real UTC time as YYYYMMDDHHMMSSZ, such as 20261207120000Z`);
      }
      return;
    case 'permanentIdentifier': {
      if (oid !== OTHER_NAME_OIDS.permanentIdentifier) {
        throw new Refusal(
          step,
          `${at} is the value of otherName ${OTHER_NAME_OIDS.permanentIdentifier} (RFC 4043), not of ${oid}; use oid ${OTHER_NAME_OIDS.permanentIdentifier}, or give the value as der`,
        );
      }
      const fields = checkFields(step, at, content, ['identifierValue', 'assigner']);
      if (fields.identifierValue !== undefined) checkText(step, `${at}.identifierValue`, fields.identifierValue);
      if (fields.assigner !== undefined) checkOid(step, `${at}.assigner`, fields.assigner);
      return;
    }
    case 'der':
      checkDerElement(step, at, content, 'the value without its [0]', '0c0161');
      // the signers put the [0] around it: given here too, it would be there twice
      if (/^(80|a0)/i.test(content)) {
        throw new Refusal(
          step,
          `${at} starts with the [0] around the value; give only the value inside it, such as 0c0161`,
        );
      }
      return;
    case 'bmp':
      checkText(step, at, content);
      // BMPString holds only the Basic Multilingual Plane: one UTF-16 unit per character
      if (/[\uD800-\uDFFF]/.test(content)) {
        throw new Refusal(step, `${at} has a character beyond U+FFFF, which a BMPString can't hold; use utf8 instead`);
      }
      return;
    default:
      checkText(step, at, content);
  }
}
