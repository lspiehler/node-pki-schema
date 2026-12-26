import { isIP } from 'node:net';
import { Refusal } from './errors.ts';
import { checkFields, isHex, quoted, shown } from './checks.ts';
import { checkSubject, type Subject } from './subject.ts';

/**
 * One name constraint (RFC 5280 4.2.1.10). A dns value covers the name and every name under it; an email value is
 * a mailbox (user@example.com), a host (example.com) or the hosts under a domain (.example.com); a uri value is a
 * host or, with a leading dot, the hosts under it; an ip value is a range in CIDR form.
 */
export type NameConstraint =
  | { type: 'dns'; value: string }
  | { type: 'email'; value: string }
  | { type: 'uri'; value: string }
  | { type: 'ip'; value: string }
  | { type: 'dirName'; value: Subject };

/** The names a CA's certificates may hold (permitted) and may not hold (excluded); at least one of the two */
export interface NameConstraints {
  permitted?: NameConstraint[];
  excluded?: NameConstraint[];
}

/** The name constraint types, in the order refusals list them */
export const NAME_CONSTRAINT_TYPES: readonly NameConstraint['type'][] = ['dns', 'email', 'uri', 'ip', 'dirName'];

// one DNS label: letters, digits and hyphens, not at either end
const LABEL = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/;

// a mailbox's local part as RFC 5322 dot-atom: Go refuses to parse a CA whose constraint has any other
const DOT_ATOM = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;

// an IPv6 address written with an IPv4 tail, such as ::ffff:192.0.2.1
const DOTTED_TAIL = /(\d+\.\d+\.\d+\.\d+)$/;

/** At most this for skipCerts and the policy constraints: far beyond any path, and every verifier reads it */
export const MAX_SKIP_CERTS = 255;

export function checkNameConstraints(step: string, path: string, fields: Record<string, unknown>): void {
  if (fields.permitted === undefined && fields.excluded === undefined) {
    throw new Refusal(step, `${path} needs permitted, excluded or both`);
  }
  for (const list of ['permitted', 'excluded'] as const) {
    const constraints = fields[list];
    if (constraints === undefined) continue;
    if (!Array.isArray(constraints) || constraints.length === 0) {
      throw new Refusal(
        step,
        `${path}.${list} must be a non-empty list, such as [{ type: 'dns', value: 'example.com' }]; leave it out for none`,
      );
    }
    constraints.forEach((constraint: unknown, i) => {
      checkConstraint(step, `${path}.${list}[${i}]`, constraint);
    });
  }
}

function checkConstraint(step: string, path: string, constraint: unknown): void {
  const { type, value } = checkFields(step, path, constraint, ['type', 'value']);
  switch (type) {
    case 'dns':
      if (value === '' && path.includes('.excluded[')) {
        throw new Refusal(step, `${path}.value is empty; a constraint on no DNS names at all isn't supported yet`);
      }
      // '.10.0.0.1' is an address with a dot, not a domain: refuse it as the address, whose fix works
      if (typeof value === 'string' && value.startsWith('.') && isIP(value.slice(1)) !== 0) {
        checkHost(step, `${path}.value`, value.slice(1), 'such as example.com');
      }
      if (typeof value === 'string' && value.startsWith('.') && value.length > 1) {
        throw new Refusal(
          step,
          `${path}.value ${quoted(value)} starts with a dot, which isn't DNS constraint syntax (RFC 5280 4.2.1.10); write ${quoted(value.slice(1))}, which covers that name and every name under it`,
        );
      }
      checkHost(step, `${path}.value`, value, 'such as example.com');
      return;
    case 'email': {
      const at = typeof value === 'string' ? value.lastIndexOf('@') : -1;
      if (at !== -1) {
        const local = (value as string).slice(0, at);
        if (!DOT_ATOM.test(local)) {
          throw new Refusal(
            step,
            `${path}.value must be a mailbox (user@example.com), a host (example.com) or a domain (.example.com); a mailbox's local part is letters, digits and !#$%&'*+/=?^_\`{|}~- with single dots between them, as Go reads it`,
          );
        }
        checkHost(step, `${path}.value`, (value as string).slice(at + 1), 'such as user@example.com');
        return;
      }
      checkHost(step, `${path}.value`, withoutDot(value), 'such as example.com or .example.com');
      return;
    }
    case 'uri':
      checkHost(
        step,
        `${path}.value`,
        withoutDot(value),
        'a host such as example.com or .example.com, without a scheme, port or path',
      );
      return;
    case 'ip':
      checkIpRange(step, `${path}.value`, value);
      return;
    case 'dirName':
      checkSubject(step, `${path}.value`, value);
      if (value.length === 0) {
        throw new Refusal(step, `${path}.value must hold at least one RDN`);
      }
      return;
    case 'otherName':
    case 'registeredId':
      throw new Refusal(
        step,
        `${path}.type ${type} can't be constrained: OpenSSL and Go reject the certificates under a CA with such a constraint; use ${NAME_CONSTRAINT_TYPES.join(', ')}`,
      );
    default:
      throw new Refusal(
        step,
        `${path}.type ${quoted(type)} isn't a constraint type; use ${NAME_CONSTRAINT_TYPES.join(', ')}`,
      );
  }
}

function withoutDot(value: unknown): unknown {
  return typeof value === 'string' && value.startsWith('.') ? value.slice(1) : value;
}

/** A host name in ASCII: whole labels, no trailing dot, no wildcard, not an IP address */
function checkHost(step: string, path: string, host: unknown, example: string): void {
  // Go refuses to parse a CA with an address as a URI host, and as a DNS name or email host it never matches
  if (typeof host === 'string' && isIP(host) !== 0) {
    throw new Refusal(
      step,
      `${path} is an IP address, which a host constraint never matches; constrain it as { type: 'ip', value: '${shown(host)}/${isIP(host) === 4 ? 32 : 128}' }`,
    );
  }
  if (typeof host !== 'string' || host.length > 253 || !host.split('.').every((label) => LABEL.test(label))) {
    throw new Refusal(
      step,
      `${path} must be a host name of whole labels (letters, digits and hyphens), ${example}; write an internationalized domain name in its xn-- (punycode) form`,
    );
  }
}

/** An IP range as checked: the address as given, its family, and the address and mask as numbers */
export interface IpRange {
  address: string;
  family: 4 | 6;
  prefix: number;
  addressBits: bigint;
  maskBits: bigint;
}

/** The CIDR range, refusing a range whose address has bits beyond its prefix */
export function checkIpRange(step: string, path: string, value: unknown): IpRange {
  const [address = '', bits, extra] = typeof value === 'string' ? value.split('/') : [];
  const family = isIP(address);
  const size = family === 4 ? 32 : 128;
  const prefix = bits !== undefined && /^(0|[1-9][0-9]{0,2})$/.test(bits) ? Number(bits) : -1;
  if (family === 0 || extra !== undefined || prefix < 0 || prefix > size || address.includes('%')) {
    throw new Refusal(step, `${path} must be an IP range in CIDR form, such as 10.0.0.0/8 or 2001:db8::/32`);
  }
  const addressBits = family === 4 ? ipv4Bits(address) : ipv6Bits(address);
  // an IPv4 range written as IPv6 (::ffff:10.0.0.0/104, or with a dotted tail such as ::10.0.0.0/104) is 16 bytes,
  // which never matches a 4-byte IPv4 address
  if (family === 6 && prefix >= 96 && (addressBits >> 32n === 0xffffn || DOTTED_TAIL.test(address))) {
    const v4 = formatBits(addressBits & 0xffffffffn, 4);
    throw new Refusal(
      step,
      `${path} ${shown(value)} is an IPv4 range written as IPv6, which never matches an IPv4 address; write ${v4}/${prefix - 96}`,
    );
  }
  const mask = (1n << BigInt(size)) - (1n << BigInt(size - prefix));
  if ((addressBits & ~mask) !== 0n) {
    throw new Refusal(
      step,
      `${path} ${shown(value)} has bits set beyond its /${prefix} prefix; write the range's first address, ${formatBits(addressBits & mask, family)}/${prefix}`,
    );
  }
  return { address, family: family === 4 ? 4 : 6, prefix, addressBits, maskBits: mask };
}

function ipv4Bits(address: string): bigint {
  return address.split('.').reduce((bits, part) => (bits << 8n) | BigInt(part), 0n);
}

function ipv6Bits(address: string): bigint {
  // an embedded IPv4 tail (::ffff:192.0.2.1) is two groups
  const tail = DOTTED_TAIL.exec(address);
  let text = address;
  if (tail?.[1] !== undefined) {
    const v4 = ipv4Bits(tail[1]);
    text = `${address.slice(0, -tail[1].length)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const [head = '', rest] = text.split('::');
  const left = head === '' ? [] : head.split(':');
  const right = rest === undefined || rest === '' ? [] : rest.split(':');
  const groups =
    rest === undefined ? left : [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right];
  return groups.reduce((bits, group) => (bits << 16n) | BigInt(`0x${group}`), 0n);
}

/** An address as numbers, written out: dotted for IPv4, eight full groups for IPv6 */
export function formatBits(bits: bigint, family: number): string {
  if (family === 4) return [24n, 16n, 8n, 0n].map((shift) => ((bits >> shift) & 0xffn).toString()).join('.');
  return Array.from({ length: 8 }, (_, i) => ((bits >> BigInt(112 - i * 16)) & 0xffffn).toString(16)).join(':');
}

/** Refuses anything but a whole number from 0 to MAX_SKIP_CERTS */
export function checkSkipCerts(step: string, path: string, value: unknown): void {
  if (!Number.isInteger(value) || (value as number) < 0 || (value as number) > MAX_SKIP_CERTS) {
    throw new Refusal(
      step,
      `${path} must be a whole number from 0 to ${MAX_SKIP_CERTS}: the number of certificates below this one before it applies`,
    );
  }
}

/**
 * An iPAddress name's text from its octets in hex, the one spelling both readers give: dotted for 4 octets, and for 16
 * RFC 5952's (lowercase, no leading zeros, the longest run of two or more zero groups as ::, the first on a tie),
 * with an IPv4-mapped address as ::ffff: and the dotted address (RFC 5952 5). Throws a RangeError for any other
 * length, which a reader then gives as a raw name.
 */
export function ipText(octets: string): string {
  if (!isHex(octets) || (octets.length !== 8 && octets.length !== 32)) {
    throw new RangeError('an IP address is 4 or 16 octets in hex');
  }
  const bits = BigInt(`0x${octets}`);
  if (octets.length === 8) return formatBits(bits, 4);
  if (bits >> 32n === 0xffffn) return `::ffff:${formatBits(bits & 0xffffffffn, 4)}`;
  const groups = Array.from({ length: 8 }, (_, i) => Number((bits >> BigInt(112 - i * 16)) & 0xffffn));
  let best = { start: -1, length: 1 };
  for (let start = 0; start < 8; start++) {
    let length = 0;
    while (start + length < 8 && groups[start + length] === 0) length++;
    if (length > best.length) best = { start, length };
    start += length;
  }
  const text = groups.map((group) => group.toString(16));
  if (best.start === -1) return text.join(':');
  return `${text.slice(0, best.start).join(':')}::${text.slice(best.start + best.length).join(':')}`;
}

/**
 * The octets in hex an iPAddress name's text or a name constraint's range is written with: the inverse of ipText and
 * ipRangeText, for every spelling of an address node:net takes (a dotted IPv4 tail, upper case, leading zeros). An
 * address gives its 4 or 16 octets; an address, a slash and a prefix length gives the address then the mask, 8 or 32
 * octets, the address as written even with bits past the prefix, since a parse gives what was sent. Throws a
 * RangeError for anything else, a zone index included.
 */
export function ipOctets(text: string): string {
  const [address = '', prefix, extra] = typeof text === 'string' ? text.split('/') : [];
  const family = isIP(address);
  if (family === 0 || address.includes('%') || extra !== undefined) {
    throw new RangeError('an IP address, or a range as an address, a slash and a prefix length');
  }
  const size = family === 4 ? 32 : 128;
  const octets = (bits: bigint) => bits.toString(16).padStart(size / 4, '0');
  const written = octets(family === 4 ? ipv4Bits(address) : ipv6Bits(address));
  if (prefix === undefined) return written;
  if (!/^(0|[1-9][0-9]{0,2})$/.test(prefix) || Number(prefix) > size) {
    throw new RangeError(`a prefix length is a whole number from 0 to ${size}`);
  }
  return written + octets((1n << BigInt(size)) - (1n << BigInt(size - Number(prefix))));
}

/**
 * A name constraint's IP range text from its octets in hex (address then mask, 8 or 32 octets): the address as ipText
 * writes it, a slash and the prefix length. Throws a RangeError for another length or a mask that isn't a prefix,
 * which no CIDR text can say: a reader then gives the extension raw.
 */
export function ipRangeText(octets: string): string {
  if (!isHex(octets) || (octets.length !== 16 && octets.length !== 64)) {
    throw new RangeError('an IP range is 8 or 32 octets in hex: the address, then the mask');
  }
  const half = octets.length / 2;
  const mask = BigInt(`0x${octets.slice(half)}`)
    .toString(2)
    .padStart(half * 4, '0');
  const prefix = mask.includes('0') ? mask.indexOf('0') : mask.length;
  if (mask !== '1'.repeat(prefix).padEnd(mask.length, '0')) {
    throw new RangeError("the mask isn't a prefix: its one bits aren't all at the start");
  }
  return `${ipText(octets.slice(0, half))}/${prefix}`;
}
