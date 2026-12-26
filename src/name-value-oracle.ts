/**
 * The shape of fixtures/name-values.json: subject values openssl x509 3.5 was run on (scripts/name-value-oracle.mjs
 * writes them), each with what OpenSSL did with it
 */
export interface NameValueOracle {
  /** `openssl version` of the run */
  openssl: string;
  counts: Record<NameValueOutcome, number>;
  /** values every OpenSSL 3.5 agrees on, with what `openssl` did */
  rows: NameValueRow[];
  /**
   * values OpenSSL 3.5.0 to 3.5.8 refuse and 3.5.9 and later read: a zero length in the long form that ends right at
   * the end of its container (hasCutZeroLength). Not in `rows` or `counts`
   */
  cutZeroLengths: {
    /** the OpenSSL that refused every row */
    refusedBy: string;
    /** the OpenSSL whose outcome each row has */
    readBy: string;
    rows: Omit<NameValueRow, 'printed'>[];
  };
}

/** OpenSSL refused the value, or read it as text or as der */
export type NameValueOutcome = 'text' | 'der' | 'refused';

export interface NameValueRow {
  /** the value's identifier octets, in hex */
  identifier: string;
  /** its content octets, in hex */
  content: string;
  /** the whole value, in hex */
  value: string;
  outcome: NameValueOutcome;
  /** what OpenSSL's RFC 2253 output printed for a value it read, where it printed one */
  printed?: string;
}
