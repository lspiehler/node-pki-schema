// Extensions that say what they mean in a typed form signing still refuses (ADR 0006 decision 3): a list with an item
// twice, and a path length on what isn't a CA. A parse result types them, and signOptionsFrom and csrOptionsFrom give
// them as der, so they sign back to the same bytes while a caller's own mistake is refused as before.
import { MAX_DER_BYTES } from './checks.ts';
import { TLS_FEATURES, checkExtension, extendedKeyUsageOid, type Extension } from './extensions.ts';
import { element, integer, objectIdentifier, sequence } from './der.ts';
import { stringValueDer } from './subject.ts';
import { POLICY_QUALIFIER_OIDS, type CertificatePolicy, type PolicyQualifier, type UserNotice } from './policies.ts';

type Named = Exclude<Extension, { oid: string }>;

const STEP = 'convert parse result';

function passes(extension: Named): boolean {
  try {
    checkExtension(STEP, 'extension', extension);
    return true;
  } catch {
    return false;
  }
}

// no item takes less: an INTEGER or object identifier of one octet
const MIN_ITEM_BYTES = 3;

/** Whether signing refuses the list only as a list: every item passes alone. A list too long for der isn't gone through */
const onlyRepeats = <T>(items: readonly T[], holding: (item: T) => Named): boolean =>
  items.length <= MAX_DER_BYTES / MIN_ITEM_BYTES && Array.from(items).every((item) => passes(holding(item)));

/**
 * The extnValue's content in hex, as signing would write it, of an extension signing refuses typed for one of the
 * reasons above and no other. Undefined for any other extension: one signing takes, or one wrong in another way, which
 * its checks then name.
 */
export function refusedFormDer(extension: Named): string | undefined {
  if (passes(extension)) return undefined;
  // a parse result can come from anywhere, so a field may not be what its type says: the checks see it first
  switch (extension.name) {
    case 'basicConstraints':
      if (
        (extension.ca as unknown) !== false ||
        extension.pathLength === undefined ||
        !passes({ ...extension, ca: true })
      )
        return undefined;
      return sequence([integer(extension.pathLength)]);
    case 'extendedKeyUsage':
      if (!Array.isArray(extension.usages) || extension.usages.length === 0) return undefined;
      if (!onlyRepeats(extension.usages, (usage) => ({ ...extension, usages: [usage] }))) return undefined;
      return sequence(extension.usages.map((usage) => objectIdentifier(extendedKeyUsageOid(usage) ?? usage)));
    case 'tlsFeature':
      if (!Array.isArray(extension.features) || extension.features.length === 0) return undefined;
      if (!onlyRepeats(extension.features, (feature) => ({ ...extension, features: [feature] }))) return undefined;
      return sequence(
        extension.features.map((feature) => integer(typeof feature === 'number' ? feature : TLS_FEATURES[feature])),
      );
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies':
      if (!Array.isArray(extension.policies) || extension.policies.length === 0) return undefined;
      if (!onlyRepeats(extension.policies, (policy) => ({ ...extension, policies: [policy] }))) return undefined;
      return sequence(extension.policies.map(policyDer));
    default:
      return undefined;
  }
}

const policyDer = ({ oid, qualifiers }: CertificatePolicy): string =>
  sequence([objectIdentifier(oid), ...(qualifiers === undefined ? [] : [sequence(qualifiers.map(qualifierDer))])]);

const qualifierDer = (qualifier: PolicyQualifier): string =>
  // the check takes a field that is there and undefined as left out
  'cps' in qualifier && (qualifier.cps as string | undefined) !== undefined
    ? sequence([objectIdentifier(POLICY_QUALIFIER_OIDS.cps), text('ia5', qualifier.cps)])
    : sequence([
        objectIdentifier(POLICY_QUALIFIER_OIDS.userNotice),
        noticeDer((qualifier as { userNotice: UserNotice }).userNotice),
      ]);

function noticeDer({ explicitText, encoding = 'utf8', organization, noticeNumbers = [] }: UserNotice): string {
  const parts: string[] = [];
  if (organization !== undefined) {
    parts.push(sequence([text('ia5', organization), sequence(noticeNumbers.map(integer))]));
  }
  if (explicitText !== undefined) {
    // VisibleString isn't a string type a name holds; the check said its text is ASCII
    parts.push(
      encoding === 'visible'
        ? element(0x1a, Buffer.from(explicitText, 'latin1').toString('hex'))
        : text(encoding, explicitText),
    );
  }
  return sequence(parts);
}

const text = (encoding: 'ia5' | 'utf8' | 'bmp', value: string): string =>
  stringValueDer(STEP, 'extension', encoding, value);
