// The values of Microsoft's certificate extensions (ADR 0006): the certificate template by identifier and version, the
// template by name, and the SID of the account a certificate is for. Application policies are certificate policies
// under another identifier, so policies.ts checks them.
import { Refusal } from './errors.ts';
import { checkChoice, checkOid, checkText } from './checks.ts';

/** The string types a template name is written in: AD CS writes a BMPString, other clients often a UTF8String */
export type TemplateNameEncoding = 'bmp' | 'utf8';

export const TEMPLATE_NAME_ENCODINGS: readonly TemplateNameEncoding[] = ['bmp', 'utf8'];

/** The largest major or minor version of a certificate template, and the largest part of a SID after the first */
export const MAX_UINT32 = 0xffffffff;

/** Checks CertificateTemplateOID's fields: the template's identifier, and its versions where it has them */
export function checkTemplateInformation(step: string, path: string, fields: Record<string, unknown>): void {
  const { template, majorVersion, minorVersion } = fields;
  checkOid(step, `${path}.template`, template);
  for (const [field, version] of [
    ['majorVersion', majorVersion],
    ['minorVersion', minorVersion],
  ] as const) {
    if (version === undefined) continue;
    if (!Number.isInteger(version) || (version as number) < 0 || (version as number) > MAX_UINT32) {
      throw new Refusal(step, `${path}.${field} must be a whole number from 0 to 4294967295`);
    }
  }
  // both are optional INTEGERs without a tag, so one alone is always the major version
  if (minorVersion !== undefined && majorVersion === undefined) {
    throw new Refusal(step, `${path}.minorVersion needs a majorVersion`);
  }
}

export function checkTemplateName(step: string, path: string, fields: Record<string, unknown>): void {
  const { templateName, encoding } = fields;
  checkText(step, `${path}.templateName`, templateName);
  const chosen = checkChoice(step, `${path}.encoding`, encoding, TEMPLATE_NAME_ENCODINGS, 'bmp');
  if (chosen === 'bmp' && /[\uD800-\uDFFF]/.test(templateName)) {
    throw new Refusal(
      step,
      `${path}.templateName has a character beyond U+FFFF, which a BMPString can't hold; use encoding utf8`,
    );
  }
}

/** The largest identifier authority, the part after S-1-: 48 bits */
const MAX_AUTHORITY = 0xffffffffffff;

/**
 * Whether the text is a security identifier as Windows writes it: S-1-, the authority in decimal, then 1 to 15 numbers
 * of 32 bits, none with a leading zero
 */
export function isSid(value: unknown): value is string {
  if (typeof value !== 'string' || !/^S-1-(0|[1-9]\d{0,14})(-(0|[1-9]\d{0,9})){1,15}$/.test(value)) return false;
  const [authority = 0, ...rest] = value.split('-').slice(2).map(Number);
  return authority <= MAX_AUTHORITY && rest.every((part) => part <= MAX_UINT32);
}

export function checkSid(step: string, path: string, sid: unknown): asserts sid is string {
  if (!isSid(sid)) {
    throw new Refusal(
      step,
      `${path} must be a security identifier as Windows writes it, such as S-1-5-21-1004336348-1177238915-682003330-512`,
    );
  }
}
