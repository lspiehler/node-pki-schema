/**
 * Every way an operation of node-openssl-cert3 or node-pki-signer2 can fail. Callers branch on the code, never on the
 * message. Both libraries use these codes, so the same failure has the same code whichever one runs.
 */
export type ErrorCode =
  | 'OPENSSL_NOT_FOUND' // the OpenSSL binary couldn't be started
  | 'OPENSSL_TOO_OLD' // the binary isn't OpenSSL 3.5 or later
  | 'OPENSSL_FAILED' // OpenSSL exited with an error
  | 'TIMEOUT' // the operation ran longer than the timeout and was stopped
  | 'ABORTED' // the caller's AbortSignal stopped the operation
  | 'WORKING_FOLDER_FAILED' // the working folder couldn't be made, written or read
  | 'CSR_SIGNATURE_INVALID' // the CSR wasn't signed with the private key of its public key, or was changed since
  | 'INVALID_OPTION' // an option was refused before anything was made
  | 'UNREADABLE_INPUT'; // a certificate or CSR to parse is one OpenSSL refuses

/** Every code, in the order they are listed above */
export const ERROR_CODES: readonly ErrorCode[] = [
  'OPENSSL_NOT_FOUND',
  'OPENSSL_TOO_OLD',
  'OPENSSL_FAILED',
  'TIMEOUT',
  'ABORTED',
  'WORKING_FOLDER_FAILED',
  'CSR_SIGNATURE_INVALID',
  'INVALID_OPTION',
  'UNREADABLE_INPUT',
];

/**
 * An option refused by a check in this package. Each library turns it into its own error with the code
 * INVALID_OPTION, the same step and the same message, so a refusal reads the same whichever library made it.
 */
export class Refusal extends Error {
  override readonly name = 'Refusal';
  readonly code = 'INVALID_OPTION';
  /** the step that refused it, for example 'sign certificate' */
  readonly step: string;
  /** what is wrong and how to fix it, without the step */
  readonly reason: string;

  constructor(step: string, reason: string, options?: { cause?: unknown }) {
    super(`${step}: ${reason}`, options?.cause === undefined ? undefined : { cause: options.cause });
    this.step = step;
    this.reason = reason;
  }
}

/**
 * The steps the readers in node-pki-signer2 and node-openssl-cert3 fail in, so input OpenSSL refuses fails with the same
 * step and code (UNREADABLE_INPUT) whichever reads it. The message is each reader's own, and never quotes the input.
 */
export const PARSE_STEPS = { certificate: 'parse certificate', csr: 'parse CSR' } as const;
