# ADR 0001: One home for the rules both libraries share

Status: accepted, 2026-12-24. Decision 6 is superseded by ADR 0003.

## Context

node-pki-signer2 is built beside node-openssl-cert3 and must take the same options and issue the same certificates.
A differential test compares the two, so both must also refuse the same mistakes with the same code and message.
Until now the option types, the checks with their refusal texts, the extension order and the limits lived in cert3,
mixed with the code that writes OpenSSL's config file. Copying them into the signer would let the two drift apart.

## Decision

1. The rules both libraries share live in this package: option types, option checks with their refusal texts, the
   recommended subject and extension order, default critical flags and string types, limits, object identifiers and
   error codes. cert3 and node-pki-signer2 depend on it, and not on each other at runtime.
2. A check refuses with `Refusal`, code `INVALID_OPTION`, the step and the reason. Each library turns it into its own
   error class with the same code and message, so callers see no difference.
3. Checks keep cert3's signatures and texts exactly, so cert3 changes nothing when it imports them.
4. A rule that exists only because of how one library works (OpenSSL's config file, command line or version
   differences) stays in that library. The signer's differential test lists those refusals and asserts them.
5. `chooseSignature` checks the signature options against the signing key and returns a typed choice, which each
   library turns into its own arguments or algorithm parameters.
6. The parser and DER reader move in later, with the parsing work. Superseded by ADR 0003: the readers stay in the
   libraries, and this package holds their result types, tables and shared checks.
7. Each library pins one exact version of this package, so a change here reaches it on purpose.

## Consequences

- One change to a rule changes both libraries, once each pins the new version.
- cert3's own tests keep proving its behaviour through OpenSSL; this package's tests call the checks directly.
- A check written for a new feature goes here first unless it is about one library's implementation.
