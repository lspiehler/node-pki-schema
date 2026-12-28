// Certificate Transparency's signed certificate timestamps, as a certificate holds them (RFC 6962 3.3, ADR 0006): an
// OCTET STRING around a TLS list, not DER.
import { Refusal } from './errors.ts';
import { checkFields, isHex } from './checks.ts';

/** One version 1 timestamp: a log's promise to publish the certificate */
export interface SignedCertificateTimestamp {
  /** the log's identifier in hex: 32 bytes, the SHA-256 of its public key */
  logId: string;
  /** UTC to the millisecond, such as 2026-12-17T18:00:00.000Z */
  timestamp: string;
  /** the timestamp's own extensions in hex, left out when there are none, as every log does today */
  extensions?: string;
  /** how the log signed: ECDSA or RSA, both with SHA-256, the only ones a log may use (RFC 6962 2.1.4) */
  algorithm: 'ecdsa' | 'rsa';
  /** in hex */
  signature: string;
}

/** The TLS numbers of the signature algorithms a log may use, after 4, the number of SHA-256 (RFC 5246 7.4.1.4.1) */
export const TIMESTAMP_ALGORITHMS = { rsa: 1, ecdsa: 3 } as const;

/** The most octets the list, each timestamp, its extensions and its signature take, all with a length of 2 octets */
export const MAX_TLS_VECTOR = 0xffff;

// version, logId, timestamp, the length of the extensions, the two algorithm numbers and the length of the signature
const FIXED_OCTETS = 1 + 32 + 8 + 2 + 2 + 2;

/** The octets of a timestamp as TLS writes it, without the length in front */
const timestampLength = ({ extensions = '', signature }: SignedCertificateTimestamp): number =>
  FIXED_OCTETS + extensions.length / 2 + signature.length / 2;

export function checkTimestamps(
  step: string,
  path: string,
  timestamps: unknown,
): asserts timestamps is SignedCertificateTimestamp[] {
  if (!Array.isArray(timestamps) || timestamps.length === 0) {
    throw new Refusal(step, `${path} must be a non-empty list of signed certificate timestamps`);
  }
  let octets = 0;
  timestamps.forEach((given: unknown, i) => {
    const at = `${path}[${i}]`;
    const fields = checkFields(step, at, given, ['logId', 'timestamp', 'extensions', 'algorithm', 'signature']);
    const { logId, timestamp, extensions, algorithm, signature } = fields;
    if (typeof logId !== 'string' || logId.length !== 64 || !isHex(logId)) {
      throw new Refusal(step, `${at}.logId must be the log's identifier, 32 bytes in hex`);
    }
    if (!isTimestamp(timestamp)) {
      throw new Refusal(
        step,
        `${at}.timestamp must be a real UTC time from 1970 on, to the millisecond, such as 2026-12-17T18:00:00.000Z`,
      );
    }
    if (extensions !== undefined && (typeof extensions !== 'string' || !isHex(extensions))) {
      throw new Refusal(step, `${at}.extensions must be hex in whole bytes; leave it out when there are none`);
    }
    if (typeof algorithm !== 'string' || !Object.hasOwn(TIMESTAMP_ALGORITHMS, algorithm)) {
      throw new Refusal(step, `${at}.algorithm must be ${Object.keys(TIMESTAMP_ALGORITHMS).join(' or ')}`);
    }
    if (typeof signature !== 'string' || !isHex(signature)) {
      throw new Refusal(step, `${at}.signature must be hex in whole bytes`);
    }
    octets += 2 + timestampLength(given as SignedCertificateTimestamp);
  });
  if (octets > MAX_TLS_VECTOR) {
    throw new Refusal(
      step,
      `${path} takes ${octets} bytes, and the list holds at most ${MAX_TLS_VECTOR}; list fewer timestamps`,
    );
  }
}

const isTimestamp = (value: unknown): value is string => {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const time = Date.parse(value);
  // a day such as February 30 is another day once parsed
  return time >= 0 && new Date(time).toISOString() === value;
};

const LAST_TIMESTAMP = BigInt(Date.parse('9999-12-31T23:59:59.999Z'));

/**
 * A timestamp's text from its 8 octets in hex, milliseconds since 1970, the one spelling both readers give. Throws a
 * RangeError for a time after the year 9999 and for anything but 8 octets.
 */
export function timestampText(octets: string): string {
  if (octets.length !== 16 || !isHex(octets)) throw new RangeError('a timestamp is 8 octets in hex');
  const time = BigInt(`0x${octets}`);
  if (time > LAST_TIMESTAMP) throw new RangeError('a timestamp after the year 9999 has no text');
  return new Date(Number(time)).toISOString();
}

/** A checked timestamp's 8 octets in hex, the inverse of timestampText */
export const timestampOctets = (timestamp: string): string => Date.parse(timestamp).toString(16).padStart(16, '0');
