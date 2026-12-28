// The few DER elements this package writes itself, in hex: a string value (subject.ts) and the extensions a parse result
// types but signing refuses typed (refused-forms.ts). The libraries' writers and readers stay their own, so the two
// remain a check on each other (ADR 0003 decision 22).

/** A DER length's octets */
export function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const octets: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) octets.unshift(rest % 256);
  return Buffer.from([0x80 | octets.length, ...octets]);
}

/** An element with a one-octet identifier around `content`, in hex */
export function element(identifier: number, content: string): string {
  return `${octet(identifier)}${derLength(content.length / 2).toString('hex')}${content}`;
}

export const sequence = (parts: readonly string[]): string => element(0x30, parts.join(''));

/** An INTEGER of a whole number of 0 or more */
export function integer(value: number): string {
  const digits = value.toString(16);
  const whole = digits.length % 2 === 0 ? digits : `0${digits}`;
  return element(0x02, parseInt(whole.slice(0, 2), 16) < 0x80 ? whole : `00${whole}`);
}

/** An OBJECT IDENTIFIER from its dotted form, which isOid takes */
export function objectIdentifier(dotted: string): string {
  const [first = 0n, second = 0n, ...rest] = dotted.split('.').map(BigInt);
  return element(0x06, [first * 40n + second, ...rest].map(arcOctets).join(''));
}

/** An arc's 7-bit groups, from its base-2 digits in one go, so a long arc costs time in proportion to its length */
function arcOctets(arc: bigint): string {
  const bits = arc.toString(2);
  const groups: string[] = [];
  for (let end = bits.length; end > 0; end -= 7) {
    const group = parseInt(bits.slice(Math.max(0, end - 7), end), 2);
    groups.push(octet(groups.length === 0 ? group : group | 0x80));
  }
  return groups.reverse().join('');
}

const octet = (value: number): string => value.toString(16).padStart(2, '0');
