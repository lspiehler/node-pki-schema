import { Refusal } from './errors.ts';
import { checkDerElement, checkFields, checkOid, isHex, quoted } from './checks.ts';
import { checkTime, positiveInteger } from './content.ts';
import { EXTENSION_OIDS, MAX_KEY_IDENTIFIER, isKeyIdentifier } from './extensions.ts';
import type { KeyReference, SignatureOptions } from './key.ts';
import { checkReasons, type CrlReason } from './locations.ts';
import { checkGeneralNames, type GeneralName } from './names.ts';
import { checkRdn, type Rdn } from './subject.ts';

/**
 * RFC 5280's CRLReason codes (5.3.1) by name; 7 is unused. 'unspecified' is written as code 0, but RFC 5280 asks
 * for no reason code instead: leave reason out. removeFromCRL belongs only in delta CRLs.
 */
export const REVOCATION_REASONS = {
  unspecified: 0,
  keyCompromise: 1,
  cACompromise: 2,
  affiliationChanged: 3,
  superseded: 4,
  cessationOfOperation: 5,
  certificateHold: 6,
  removeFromCRL: 8,
  privilegeWithdrawn: 9,
  aACompromise: 10,
} as const;

export type RevocationReason = keyof typeof REVOCATION_REASONS;

/** One revoked certificate */
export interface CrlEntry {
  /** the certificate's serial number in hex, as checkSerialNumber takes it */
  serialNumber: string;
  /** UTC to the second, such as 2026-12-17T18:00:00Z */
  revocationDate: string;
  /** left out, the entry has no reason code */
  reason?: RevocationReason;
  /** when the key is known or thought to have been compromised, or the certificate became invalid otherwise */
  invalidityDate?: string;
  /** in an indirect CRL: who issued this certificate; left out, the CRL's issuer (ADR 0002) */
  certificateIssuer?: GeneralName[];
}

/**
 * One CRL extension. Each named one has the criticality RFC 5280 gives it, so critical can be left out; given, it
 * must match. The CRL number is the number option, never an extension here.
 */
export type CrlExtension =
  /** keyIdentifier in hex; left out, the CA certificate's subjectKeyIdentifier */
  | { name: 'authorityKeyIdentifier'; critical?: false; keyIdentifier?: string }
  /**
   * What the CRL covers (RFC 5280 5.2.5), for partitioned and indirect CRLs. At most one of fullName and
   * nameRelativeToCRLIssuer, and at most one of the three only... flags may be true
   */
  | {
      name: 'issuingDistributionPoint';
      critical?: true;
      /** names of this CRL, usually its URLs: the same as in the certificates' crlDistributionPoints */
      fullName?: GeneralName[];
      /** the CRL's name relative to its issuer's name */
      nameRelativeToCRLIssuer?: Rdn;
      onlyContainsUserCerts?: boolean;
      onlyContainsCACerts?: boolean;
      onlySomeReasons?: CrlReason[];
      /** the CRL lists certificates of other issuers too, named by their entries' certificateIssuer */
      indirectCRL?: boolean;
      /** attribute certificates only (RFC 5755); RFC 5280's own profile leaves it false */
      onlyContainsAttributeCerts?: boolean;
    }
  /** makes the CRL a delta CRL: the changes since the complete CRL whose number is baseCrlNumber (hex) */
  | { name: 'deltaCRLIndicator'; critical?: true; baseCrlNumber: string }
  /** where the delta CRLs of this complete CRL are: a fullName for each point, never reasons or crlIssuer */
  | { name: 'freshestCRL'; critical?: false; points: { fullName: GeneralName[] }[] }
  /** any other extension: der is the extnValue's content in hex, one DER element */
  | { oid: string; critical: boolean; der: string };

export type CrlExtensionName = Exclude<CrlExtension, { oid: string }>['name'];

/** The object identifiers of the CRL extensions known by name, and of the CRL number and the entry extensions */
export const CRL_EXTENSION_OIDS = {
  authorityKeyIdentifier: EXTENSION_OIDS.authorityKeyIdentifier,
  issuingDistributionPoint: '2.5.29.28',
  deltaCRLIndicator: '2.5.29.27',
  freshestCRL: '2.5.29.46',
  cRLNumber: '2.5.29.20',
  reasonCode: '2.5.29.21',
  holdInstructionCode: '2.5.29.23',
  invalidityDate: '2.5.29.24',
  certificateIssuer: '2.5.29.29',
} as const;

/** The entry extensions, and the entry option that writes each; holdInstructionCode isn't written */
const ENTRY_EXTENSIONS: Readonly<Record<string, string | undefined>> = {
  reasonCode: 'reason',
  holdInstructionCode: undefined,
  invalidityDate: 'invalidityDate',
  certificateIssuer: 'certificateIssuer',
};

export interface CreateCrlOptions {
  ca: {
    /** PEM; the CRL's issuer name is taken from it */
    certificate: string;
    key: KeyReference;
  };
  /** UTC to the second, such as 2026-12-24T18:00:00Z */
  thisUpdate: string;
  /** when the next CRL is due; later than thisUpdate */
  nextUpdate: string;
  /** the cRLNumber in hex, 00 to 20 bytes: higher for every CRL the CA issues, delta CRLs included */
  number: string;
  /** the revoked certificates; an empty list makes a CRL that revokes nothing */
  entries: CrlEntry[];
  /** issued in the order given, with cRLNumber after them */
  extensions?: CrlExtension[];
  /** how the CRL is signed; left out, the signer's default for the CA key */
  signature?: SignatureOptions;
  signal?: AbortSignal;
}

/** The fields CreateCrlOptions takes */
export const CRL_OPTIONS: readonly string[] = [
  'ca',
  'thisUpdate',
  'nextUpdate',
  'number',
  'entries',
  'extensions',
  'signature',
  'signal',
];

/** An entry, checked: the serial number in lowercase hex without leading zero octets, times as YYYYMMDDHHMMSSZ */
export interface CheckedCrlEntry {
  /** the entry's position in the entries given, so a refusal after sorting names the entry the caller wrote */
  index: number;
  serialNumber: string;
  revocationDate: string;
  reason?: RevocationReason;
  invalidityDate?: string;
  certificateIssuer?: GeneralName[];
}

/**
 * The CRL's content, checked, and how a native signer writes it to match OpenSSL byte for byte:
 * - the issuer is the CA certificate's subject, its DER as it is; the PEM label is X509 CRL; always version 2
 * - thisUpdate, nextUpdate and revocationDate are YYYYMMDDHHMMSSZ, issued as UTCTime from 1950 to 2049 and
 *   GeneralizedTime otherwise (RFC 5280 5.1.2.4); invalidityDate is always GeneralizedTime (5.3.2)
 * - numbers and serial numbers are lowercase hex without leading zero octets ('00' for zero), baseCrlNumber in the
 *   returned extensions too; serialNumberContents gives their DER INTEGER contents
 * - entries come sorted by serial number as unsigned integers (stable), the order they are issued in; with none,
 *   revokedCertificates is left out (5.1.2.6); each keeps its position in the entries given as index, and a signer
 *   names an entry it refuses as entries[index]
 * - an entry's extensions are reasonCode, then invalidityDate (both non-critical), then certificateIssuer
 *   (critical); with none, crlEntryExtensions is left out
 * - in an indirect CRL an entry without certificateIssuer belongs to the CRL's issuer; the writer puts
 *   certificateIssuer on every entry whose issuer differs from the entry before it, the first entry's "before" being
 *   the CRL's issuer
 * - extensions are issued in the order given, then cRLNumber, non-critical, last
 * - authorityKeyIdentifier holds only keyIdentifier: the one given, or the CA certificate's subjectKeyIdentifier
 * - issuingDistributionPoint leaves out false flags (DEFAULT FALSE) and writes true as ff; onlySomeReasons is a
 *   minimal BIT STRING (bit = CRL_REASONS index plus one, trailing zero bits dropped); nameRelativeToCRLIssuer is a
 *   SET OF sorted by encoding; directory and relative names take the string types of a subject with stringEncoding
 *   'default'
 */
export interface CheckedCrl {
  thisUpdate: string;
  nextUpdate: string;
  number: string;
  entries: CheckedCrlEntry[];
  extensions: CrlExtension[];
}

/** The fields each CRL extension takes */
const FIELDS: Record<CrlExtensionName, string[]> = {
  authorityKeyIdentifier: ['name', 'critical', 'keyIdentifier'],
  issuingDistributionPoint: [
    'name',
    'critical',
    'fullName',
    'nameRelativeToCRLIssuer',
    'onlyContainsUserCerts',
    'onlyContainsCACerts',
    'onlySomeReasons',
    'indirectCRL',
    'onlyContainsAttributeCerts',
  ],
  deltaCRLIndicator: ['name', 'critical', 'baseCrlNumber'],
  freshestCRL: ['name', 'critical', 'points'],
};

/** The criticality RFC 5280 gives each named CRL extension */
const CRITICAL: Record<CrlExtensionName, { critical: boolean; section: string }> = {
  authorityKeyIdentifier: { critical: false, section: '5.2.1' },
  issuingDistributionPoint: { critical: true, section: '5.2.5' },
  deltaCRLIndicator: { critical: true, section: '5.2.4' },
  freshestCRL: { critical: false, section: '5.2.6' },
};

const ONLY = ['onlyContainsUserCerts', 'onlyContainsCACerts', 'onlyContainsAttributeCerts'] as const;

const ENTRY_FIELDS = ['serialNumber', 'revocationDate', 'reason', 'invalidityDate', 'certificateIssuer'];

/**
 * Checks everything a CRL holds but the CA and the signature: the times, the number, the entries and the
 * extensions. `fields` are the caller's options, already limited to CRL_OPTIONS.
 */
export function checkCrl(step: string, fields: Record<string, unknown>): CheckedCrl {
  const thisUpdate = checkTime(step, 'thisUpdate', fields.thisUpdate);
  const nextUpdate = checkTime(step, 'nextUpdate', fields.nextUpdate);
  if (nextUpdate <= thisUpdate) {
    throw new Refusal(step, 'nextUpdate must be later than thisUpdate; give a later nextUpdate');
  }
  const number = checkCrlNumber(step, 'number', fields.number);
  const given = fields.extensions === undefined ? [] : fields.extensions;
  const extensions = checkCrlExtensions(step, 'extensions', given, number);
  const delta = extensions.some((extension) => 'name' in extension && extension.name === 'deltaCRLIndicator');
  const scope = extensions.find(
    (extension): extension is Extract<CrlExtension, { name: 'issuingDistributionPoint' }> =>
      'name' in extension && extension.name === 'issuingDistributionPoint',
  );
  const entries = checkEntries(step, 'entries', fields.entries, {
    delta,
    indirect: scope?.indirectCRL === true,
    reasons: scope?.onlySomeReasons,
  });
  return { thisUpdate, nextUpdate, number, entries, extensions };
}

/**
 * A CRL number in hex, 0 or more and at most 20 octets without leading zero octets (RFC 5280 5.2.3): lowercase hex
 * without leading zero octets, '00' for 0. `fix` ends the refusal.
 */
export function checkCrlNumber(
  step: string,
  path: string,
  value: unknown,
  fix = 'give each CRL of the CA a higher number',
): string {
  const zero = typeof value === 'string' && isHex(value) && /^(00)+$/.test(value);
  const significant = zero ? '00' : positiveInteger(value);
  if (significant === undefined) {
    throw new Refusal(
      step,
      `${path} must be hex in whole bytes, a non-negative integer of at most 20 bytes, such as 1a; ${fix}`,
    );
  }
  return significant.toLowerCase();
}

/** Key order and object shape don't make two names different: the same name always gives the same text */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function checkEntries(
  step: string,
  path: string,
  value: unknown,
  { delta, indirect, reasons }: { delta: boolean; indirect: boolean; reasons: CrlReason[] | undefined },
): CheckedCrlEntry[] {
  if (!Array.isArray(value)) {
    throw new Refusal(
      step,
      `${path} must be a list of revoked certificates; an empty list makes a CRL that revokes nothing`,
    );
  }
  // a serial number is unique per issuer: in an indirect CRL, per certificateIssuer (RFC 5280 5.3.3)
  const seen = new Map<string, number>();
  const checked = value.map((entry: unknown, i): CheckedCrlEntry => {
    const at = `${path}[${i}]`;
    if (typeof entry === 'object' && entry !== null && 'holdInstructionCode' in entry) {
      throw new Refusal(
        step,
        `${at}.holdInstructionCode isn't supported: RFC 5280 dropped hold instructions; leave it out, certificateHold needs none`,
      );
    }
    const given = checkFields(step, at, entry, ENTRY_FIELDS);
    const serialNumber = positiveInteger(given.serialNumber)?.toLowerCase();
    if (serialNumber === undefined) {
      throw new Refusal(
        step,
        `${at}.serialNumber must be the revoked certificate's serial number in hex: whole bytes, above zero and at most 20 bytes as a positive integer, such as 0a1b2c`,
      );
    }
    const result: CheckedCrlEntry = {
      index: i,
      serialNumber,
      revocationDate: checkTime(step, `${at}.revocationDate`, given.revocationDate),
    };
    if (given.reason !== undefined) {
      if (typeof given.reason !== 'string' || !Object.hasOwn(REVOCATION_REASONS, given.reason)) {
        throw new Refusal(
          step,
          `${at}.reason must be one of ${Object.keys(REVOCATION_REASONS).join(', ')}; leave it out when there is no reason to give`,
        );
      }
      if (given.reason === 'removeFromCRL' && !delta) {
        throw new Refusal(
          step,
          `${at}.reason removeFromCRL belongs only in a delta CRL (RFC 5280 5.3.1); add a deltaCRLIndicator extension, or give another reason`,
        );
      }
      result.reason = given.reason as RevocationReason;
    }
    if (
      reasons !== undefined &&
      result.reason !== 'removeFromCRL' &&
      !(reasons as readonly string[]).includes(result.reason ?? '')
    ) {
      throw new Refusal(
        step,
        `${at}.reason must be one of the issuingDistributionPoint's onlySomeReasons (${reasons.join(', ')}), the only reasons this CRL covers (RFC 5280 5.2.5); give one of them, or list the certificate in the CRL for its reason`,
      );
    }
    if (given.invalidityDate !== undefined) {
      result.invalidityDate = checkTime(step, `${at}.invalidityDate`, given.invalidityDate);
    }
    if (given.certificateIssuer !== undefined) {
      checkGeneralNames(step, `${at}.certificateIssuer`, given.certificateIssuer);
      if (!indirect) {
        throw new Refusal(
          step,
          `${at}.certificateIssuer belongs only in an indirect CRL (RFC 5280 5.3.3); add an issuingDistributionPoint extension with indirectCRL: true, or leave it out`,
        );
      }
      result.certificateIssuer = given.certificateIssuer;
    }
    const key = `${result.certificateIssuer === undefined ? '' : canonical(result.certificateIssuer)} ${serialNumber}`;
    const first = seen.get(key);
    if (first !== undefined) {
      throw new Refusal(
        step,
        `${at}.serialNumber is the serial number of ${path}[${first}] again${indirect ? ', from the same issuer' : ''}; list each certificate once`,
      );
    }
    seen.set(key, i);
    return result;
  });
  // shorter numbers are smaller; numbers of one length compare as text (lowercase hex without leading zeros)
  return checked.sort(
    (a, b) =>
      a.serialNumber.length - b.serialNumber.length ||
      (a.serialNumber < b.serialNumber ? -1 : a.serialNumber > b.serialNumber ? 1 : 0) ||
      a.index - b.index,
  );
}

/** Refuses anything but a list of CRL extensions, each once, that RFC 5280 allows together */
export function checkCrlExtensions(step: string, path: string, given: unknown, number: string): CrlExtension[] {
  if (!Array.isArray(given)) {
    throw new Refusal(step, `${path} must be a list of CRL extensions, such as [{ name: 'authorityKeyIdentifier' }]`);
  }
  const seen = new Set<string>();
  const extensions = given.map((extension: unknown, i) => {
    const at = `${path}[${i}]`;
    const { oid, checked } = checkCrlExtension(step, at, extension, number);
    if (seen.has(oid)) {
      throw new Refusal(step, `${at} is extension ${oid} again; list each extension once`);
    }
    seen.add(oid);
    return checked;
  });
  const place = (name: CrlExtensionName) =>
    extensions.findIndex((extension: CrlExtension) => 'name' in extension && extension.name === name);
  const freshest = place('freshestCRL');
  if (freshest !== -1 && place('deltaCRLIndicator') !== -1) {
    throw new Refusal(
      step,
      `${path}[${freshest}] is freshestCRL, which a delta CRL can't have (RFC 5280 5.2.6); leave it out of CRLs with a deltaCRLIndicator`,
    );
  }
  return extensions;
}

/** Checks one CRL extension; returns its object identifier, and the extension with baseCrlNumber normalized */
function checkCrlExtension(
  step: string,
  path: string,
  extension: unknown,
  number: string,
): { oid: string; checked: CrlExtension } {
  if (typeof extension !== 'object' || extension === null) {
    throw new Refusal(step, `${path} must be an object with a name, or an oid and der`);
  }
  const given = extension as Record<string, unknown>;
  if (given.name === undefined) {
    checkFields(step, path, extension, ['oid', 'critical', 'der']);
    return { oid: checkCustom(step, path, given), checked: extension as CrlExtension };
  }
  if (typeof given.name !== 'string' || !Object.hasOwn(FIELDS, given.name)) {
    throw new Refusal(
      step,
      `${path}.name ${quoted(given.name)} isn't a CRL extension this version writes; use ${Object.keys(FIELDS).join(', ')}, or { oid, critical, der }`,
    );
  }
  const name = given.name as CrlExtensionName;
  const fields = checkFields(step, path, extension, FIELDS[name]);
  const rule = CRITICAL[name];
  if (fields.critical !== undefined && fields.critical !== rule.critical) {
    throw new Refusal(
      step,
      `${path}.critical must be ${String(rule.critical)}: ${name} is ${rule.critical ? 'always' : 'never'} critical (RFC 5280 ${rule.section}); leave critical out`,
    );
  }
  switch (name) {
    case 'authorityKeyIdentifier':
      if (fields.keyIdentifier !== undefined && !isKeyIdentifier(fields.keyIdentifier)) {
        throw new Refusal(
          step,
          `${path}.keyIdentifier must be 1 to ${MAX_KEY_IDENTIFIER} bytes in hex, such as a1b2c3; leave it out to copy the CA certificate's subjectKeyIdentifier`,
        );
      }
      break;
    case 'issuingDistributionPoint':
      checkIssuingDistributionPoint(step, path, fields);
      break;
    case 'deltaCRLIndicator': {
      const base = checkCrlNumber(
        step,
        `${path}.baseCrlNumber`,
        fields.baseCrlNumber,
        'give the number of the complete CRL this delta builds on',
      );
      if (BigInt(`0x${base}`) >= BigInt(`0x${number}`)) {
        throw new Refusal(
          step,
          `${path}.baseCrlNumber must be lower than number: a delta CRL lists the changes since an earlier complete CRL (RFC 5280 5.2.4); give the number of the complete CRL this delta builds on`,
        );
      }
      // a copy: the caller's options stay as they were
      return {
        oid: CRL_EXTENSION_OIDS[name],
        checked: { ...(fields as CrlExtension), baseCrlNumber: base } as CrlExtension,
      };
    }
    case 'freshestCRL':
      checkFreshestPoints(step, `${path}.points`, fields.points);
      break;
  }
  return { oid: CRL_EXTENSION_OIDS[name], checked: fields as CrlExtension };
}

/** freshestCRL's points: each a fullName only (RFC 5280 5.2.6) */
function checkFreshestPoints(step: string, path: string, points: unknown): void {
  if (!Array.isArray(points) || points.length === 0) {
    throw new Refusal(
      step,
      `${path} must be a non-empty list, such as [{ fullName: [{ type: 'uri', value: 'http://pki.example.com/delta.crl' }] }]`,
    );
  }
  points.forEach((point: unknown, i) => {
    const at = `${path}[${i}]`;
    if (typeof point === 'object' && point !== null && ('reasons' in point || 'crlIssuer' in point)) {
      throw new Refusal(
        step,
        `${at} can't have reasons or crlIssuer in freshestCRL (RFC 5280 5.2.6); give only its fullName`,
      );
    }
    const { fullName } = checkFields(step, at, point, ['fullName']);
    if (fullName === undefined) {
      throw new Refusal(step, `${at} needs a fullName: the names of the delta CRLs, usually their URLs`);
    }
    checkGeneralNames(step, `${at}.fullName`, fullName);
  });
}

function checkIssuingDistributionPoint(step: string, path: string, fields: Record<string, unknown>): void {
  if (fields.fullName !== undefined && fields.nameRelativeToCRLIssuer !== undefined) {
    throw new Refusal(
      step,
      `${path} can have a fullName or a nameRelativeToCRLIssuer, not both (RFC 5280 5.2.5); keep one`,
    );
  }
  if (fields.fullName !== undefined) checkGeneralNames(step, `${path}.fullName`, fields.fullName);
  if (fields.nameRelativeToCRLIssuer !== undefined) {
    checkRdn(step, `${path}.nameRelativeToCRLIssuer`, fields.nameRelativeToCRLIssuer);
  }
  for (const flag of [...ONLY, 'indirectCRL']) {
    if (fields[flag] !== undefined && typeof fields[flag] !== 'boolean') {
      throw new Refusal(step, `${path}.${flag} must be true or false`);
    }
  }
  if (ONLY.filter((flag) => fields[flag] === true).length > 1) {
    throw new Refusal(
      step,
      `${path} can set only one of ${ONLY.join(', ')} to true (RFC 5280 5.2.5); make a CRL for each`,
    );
  }
  if (fields.onlySomeReasons !== undefined) checkReasons(step, `${path}.onlySomeReasons`, fields.onlySomeReasons);
  const empty =
    fields.fullName === undefined &&
    fields.nameRelativeToCRLIssuer === undefined &&
    fields.onlySomeReasons === undefined &&
    [...ONLY, 'indirectCRL'].every((flag) => fields[flag] !== true);
  if (empty) {
    throw new Refusal(
      step,
      `${path} must say what the CRL covers: a fullName, a nameRelativeToCRLIssuer, onlySomeReasons, or a flag set to true (RFC 5280 5.2.5 forbids an empty one); or leave the extension out`,
    );
  }
}

function checkCustom(step: string, path: string, fields: Record<string, unknown>): string {
  checkOid(step, `${path}.oid`, fields.oid);
  const named = Object.entries(CRL_EXTENSION_OIDS).find(([, oid]) => oid === fields.oid);
  if (named !== undefined) {
    const entryOption = ENTRY_EXTENSIONS[named[0]];
    const fix =
      named[0] === 'cRLNumber'
        ? 'give it as the number option'
        : Object.hasOwn(FIELDS, named[0])
          ? `write it as { name: '${named[0]}', ... }`
          : entryOption !== undefined
            ? `it belongs in an entry: give it as entries[].${entryOption}`
            : "it belongs in an entry, and this version doesn't write it; leave it out";
    throw new Refusal(step, `${path}.oid ${fields.oid} is ${named[0]}; ${fix}`);
  }
  if (typeof fields.critical !== 'boolean') {
    throw new Refusal(step, `${path}.critical must be true or false`);
  }
  checkDerElement(step, `${path}.der`, fields.der, "the extnValue's content", '0500 for NULL');
  return fields.oid;
}
