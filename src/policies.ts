import { Refusal } from './errors.ts';
import { checkAscii, checkChoice, checkFields, checkOid, checkText } from './checks.ts';

/** A user notice (RFC 5280 4.2.1.4): a text, a reference to an organization's numbered notices, or both */
export interface UserNotice {
  /** at most 200 characters */
  explicitText?: string;
  /**
   * explicitText's string type; default 'utf8', as RFC 5280 asks. 'visible' (VisibleString) holds only ASCII, and 'bmp'
   * (BMPString) characters up to U+FFFF: RFC 5280 says CAs must not use either, and older certificates have both
   */
  encoding?: 'utf8' | 'visible' | 'bmp';
  /** written as IA5String, so ASCII only; at most 200 characters */
  organization?: string;
  /** the organization's notice numbers; left out, the certificate holds an empty list */
  noticeNumbers?: number[];
}

export type PolicyQualifier = { cps: string } | { userNotice: UserNotice };

/** Each policy qualifier's object identifier (RFC 5280 4.2.1.4) */
export const POLICY_QUALIFIER_OIDS = {
  cps: '1.3.6.1.5.5.7.2.1',
  userNotice: '1.3.6.1.5.5.7.2.2',
} as const;

export interface CertificatePolicy {
  oid: string;
  /** in the order they are issued */
  qualifiers?: PolicyQualifier[];
}

/** RFC 5280's bound for DisplayText, in characters */
export const MAX_DISPLAY_TEXT = 200;

export function checkPolicies(step: string, path: string, policies: unknown): asserts policies is CertificatePolicy[] {
  if (!Array.isArray(policies) || policies.length === 0) {
    throw new Refusal(step, `${path} must be a non-empty list, such as [{ oid: '2.23.140.1.2.1' }]`);
  }
  const seen = new Set<string>();
  // Array.from gives a missing item as undefined, which is refused, where forEach passes over it
  Array.from(policies).forEach((policy: unknown, i) => {
    const at = `${path}[${i}]`;
    const { oid, qualifiers } = checkFields(step, at, policy, ['oid', 'qualifiers']);
    checkOid(step, `${at}.oid`, oid);
    if (seen.has(oid)) {
      throw new Refusal(step, `${at}.oid ${oid} is listed twice (RFC 5280 4.2.1.4)`);
    }
    seen.add(oid);
    if (qualifiers === undefined) return;
    if (!Array.isArray(qualifiers) || qualifiers.length === 0) {
      throw new Refusal(step, `${at}.qualifiers must be a non-empty list, or left out`);
    }
    Array.from(qualifiers).forEach((qualifier: unknown, j) => {
      checkQualifier(step, `${at}.qualifiers[${j}]`, qualifier);
    });
  });
}

function checkQualifier(step: string, path: string, qualifier: unknown): void {
  const { cps, userNotice } = checkFields(step, path, qualifier, ['cps', 'userNotice']);
  if ((cps === undefined) === (userNotice === undefined)) {
    throw new Refusal(step, `${path} must have either cps or userNotice`);
  }
  if (cps !== undefined) {
    checkText(step, `${path}.cps`, cps);
    checkAscii(step, `${path}.cps`, cps, 'it is an IA5String');
    return;
  }
  const at = `${path}.userNotice`;
  const notice = checkFields(step, at, userNotice, ['explicitText', 'encoding', 'organization', 'noticeNumbers']);
  const { explicitText, organization, noticeNumbers } = notice;
  if (explicitText === undefined && organization === undefined) {
    throw new Refusal(step, `${at} must have an explicitText, an organization, or both`);
  }
  const encoding = checkChoice(step, `${at}.encoding`, notice.encoding, ['utf8', 'visible', 'bmp'], 'utf8');
  if (explicitText !== undefined) {
    checkDisplayText(step, `${at}.explicitText`, explicitText);
    if (encoding === 'visible') checkAscii(step, `${at}.explicitText`, explicitText, 'its encoding is visible');
    if (encoding === 'bmp' && /[\uD800-\uDFFF]/.test(explicitText)) {
      throw new Refusal(
        step,
        `${at}.explicitText has a character beyond U+FFFF, which a BMPString can't hold; use encoding utf8`,
      );
    }
  } else if (notice.encoding !== undefined) {
    throw new Refusal(step, `${at}.encoding applies to explicitText; leave it out without one`);
  }
  if (organization !== undefined) {
    checkDisplayText(step, `${at}.organization`, organization);
    checkAscii(step, `${at}.organization`, organization, 'it is an IA5String');
  }
  if (noticeNumbers === undefined) return;
  // without an organization, OpenSSL writes an invalid one instead of refusing
  if (organization === undefined) {
    throw new Refusal(step, `${at}.noticeNumbers needs an organization`);
  }
  if (
    !Array.isArray(noticeNumbers) ||
    noticeNumbers.length === 0 ||
    !Array.from(noticeNumbers, (number: unknown) => Number.isSafeInteger(number) && (number as number) >= 0).every(
      Boolean,
    )
  ) {
    throw new Refusal(step, `${at}.noticeNumbers must be a non-empty list of whole numbers of 0 or more, or left out`);
  }
}

function checkDisplayText(step: string, path: string, value: unknown): asserts value is string {
  checkText(step, path, value);
  const length = Array.from(value).length;
  if (length > MAX_DISPLAY_TEXT) {
    throw new Refusal(step, `${path} is ${length} characters; RFC 5280 4.2.1.4 allows at most ${MAX_DISPLAY_TEXT}`);
  }
}
