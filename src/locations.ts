import { Refusal } from './errors.ts';
import { checkFields, isOid, quoted } from './checks.ts';
import { checkGeneralName, checkGeneralNames, type GeneralName } from './names.ts';

/** One entry of authorityInfoAccess (RFC 5280 4.2.2.1): how to reach the CA's certificate or OCSP responder */
export interface AccessDescription {
  /** 'caIssuers', 'ocsp', or another method's object identifier */
  method: 'caIssuers' | 'ocsp' | (string & {});
  location: GeneralName;
}

/**
 * The revocation reasons a CRL can be limited to (RFC 5280 4.2.1.13), in ReasonFlags order. A reason's bit is its
 * index plus one: keyCompromise is bit 1, and bit 0 (unused) is no reason
 */
export const CRL_REASONS = [
  'keyCompromise',
  'cACompromise',
  'affiliationChanged',
  'superseded',
  'cessationOfOperation',
  'certificateHold',
  'privilegeWithdrawn',
  'aACompromise',
] as const;

export type CrlReason = (typeof CRL_REASONS)[number];

/** One place a CRL is found (RFC 5280 4.2.1.13); it needs a fullName, a crlIssuer, or both */
export interface DistributionPoint {
  /** names of the same CRL, usually its URLs */
  fullName?: GeneralName[];
  reasons?: CrlReason[];
  /** who signs the CRL, when it isn't the certificate's issuer */
  crlIssuer?: GeneralName[];
}

/** The access methods known by name; any other is given as an object identifier */
export const ACCESS_METHODS = ['caIssuers', 'ocsp'] as const;

/** Each access method's object identifier (RFC 5280 4.2.2.1) */
export const ACCESS_METHOD_OIDS: Readonly<Record<(typeof ACCESS_METHODS)[number], string>> = {
  caIssuers: '1.3.6.1.5.5.7.48.2',
  ocsp: '1.3.6.1.5.5.7.48.1',
};

export function checkAccess(step: string, path: string, access: unknown): asserts access is AccessDescription[] {
  if (!Array.isArray(access) || access.length === 0) {
    throw new Refusal(
      step,
      `${path} must be a non-empty list, such as [{ method: 'caIssuers', location: { type: 'uri', value: 'http://pki.example.com/ca.crt' } }]`,
    );
  }
  access.forEach((description: unknown, i) => {
    const at = `${path}[${i}]`;
    const { method, location } = checkFields(step, at, description, ['method', 'location']);
    if (typeof method !== 'string' || (!(ACCESS_METHODS as readonly string[]).includes(method) && !isOid(method))) {
      throw new Refusal(
        step,
        `${at}.method ${quoted(method)} isn't allowed; use ${ACCESS_METHODS.join(', ')}, or an object identifier`,
      );
    }
    checkGeneralName(step, `${at}.location`, location);
  });
}

export function checkPoints(step: string, path: string, points: unknown): asserts points is DistributionPoint[] {
  if (!Array.isArray(points) || points.length === 0) {
    throw new Refusal(
      step,
      `${path} must be a non-empty list, such as [{ fullName: [{ type: 'uri', value: 'http://pki.example.com/ca.crl' }] }]`,
    );
  }
  points.forEach((point: unknown, i) => {
    const at = `${path}[${i}]`;
    const { fullName, reasons, crlIssuer } = checkFields(step, at, point, ['fullName', 'reasons', 'crlIssuer']);
    if (fullName === undefined && crlIssuer === undefined) {
      throw new Refusal(step, `${at} must have a fullName, a crlIssuer, or both (RFC 5280 4.2.1.13)`);
    }
    if (fullName !== undefined) checkGeneralNames(step, `${at}.fullName`, fullName);
    if (crlIssuer !== undefined) checkGeneralNames(step, `${at}.crlIssuer`, crlIssuer);
    if (reasons !== undefined) checkReasons(step, `${at}.reasons`, reasons);
  });
}

/** A non-empty list of different reasons from CRL_REASONS, as a distribution point limits its CRL to */
export function checkReasons(step: string, path: string, reasons: unknown): asserts reasons is CrlReason[] {
  if (
    !Array.isArray(reasons) ||
    reasons.length === 0 ||
    !Array.from(
      reasons,
      (reason: unknown) => typeof reason === 'string' && (CRL_REASONS as readonly string[]).includes(reason),
    ).every(Boolean) ||
    new Set(reasons).size !== reasons.length
  ) {
    throw new Refusal(
      step,
      `${path} must be a non-empty list of different reasons from ${CRL_REASONS.join(', ')}; leave it out for a CRL that covers them all`,
    );
  }
}
