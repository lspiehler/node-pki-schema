# ADR 0002: The CRL options

Status: accepted, 2026-12-24

## Context

node-openssl-cert2's CRLs had no CRL number and no authority key identifier, a fixed hash, a number of days instead of
times, and positional index arrays. node-openssl-cert3 and node-pki-signer2 get a CRL function each, so the options and
their checks come here first. Partitioned CRLs have to work from the start, and the shape leaves room for delta and
indirect CRLs.

## Decision

1. `CreateCrlOptions` follows `SignOptions`: `ca` (certificate and key), `thisUpdate`, `nextUpdate`, `number`,
   `entries`, `extensions`, `signature` and `signal`.
2. `number` is required. RFC 5280 requires a cRLNumber in every CRL, so every CRL is version 2. It is hex like
   `serialNumber`, from 00 to 20 octets once leading zero octets are dropped, and `checkCrl` returns it in lowercase
   without them. `baseCrlNumber` follows the same rule, and `checkCrl` returns the extensions as a copy with it
   normalized, so both libraries encode the same minimal INTEGER.
3. `thisUpdate` and `nextUpdate` are required UTC times to the second, and nextUpdate is later than thisUpdate. RFC
   5280 requires nextUpdate.
4. An entry is `{ serialNumber, revocationDate, reason?, invalidityDate?, certificateIssuer? }`. A serial number follows
   the rules of `serialNumber` and appears once per issuer, compared without leading zeros and case. A revocation date
   after thisUpdate is allowed: a database that rounds to the second can store one. The rules refuse only zero and 20
   bytes with the top bit set, so every serial number RFC 5280 allows is taken. `holdInstructionCode` is refused: RFC
   5280 dropped it. `checkCrl` returns the entries sorted by serial number as unsigned integers, stably, because OpenSSL
   issues them in that order. Each entry keeps its position in the entries given as `index`, so a library that refuses
   an entry after sorting names it as `entries[index]`, the entry the caller wrote.
5. `reason` takes RFC 5280's ten CRLReason names, with their codes in `REVOCATION_REASONS`. `unspecified` is
   accepted because CAs in use issue it. `removeFromCRL` is refused outside a delta CRL. When the
   issuingDistributionPoint has `onlySomeReasons`, an entry without one of those reasons is refused, `unspecified`
   and a missing reason included, since the CRL doesn't cover it and a verifier would never find the revocation
   (RFC 5280 5.2.5). `removeFromCRL` in a delta CRL is the exception.
6. The named CRL extensions are `authorityKeyIdentifier`, `issuingDistributionPoint`, `deltaCRLIndicator` and
   `freshestCRL`, plus `{ oid, critical, der }` for any other. Each named one has the criticality RFC 5280 gives it,
   so `critical` can be left out and is refused when it says otherwise. A custom extension with the identifier of a
   named one, of the cRLNumber or of an entry extension is refused.
7. `issuingDistributionPoint` is flat, like `DistributionPoint`: `fullName` or `nameRelativeToCRLIssuer` (one RDN),
   the three `onlyContains...` flags, `onlySomeReasons` (the `CRL_REASONS` of distribution points) and
   `indirectCRL`. At most one flag of the three is true, and an extension that says nothing is refused (RFC 5280
   5.2.5). `onlyContainsAttributeCerts` is accepted: RFC 5280's profile leaves it false, but CRLs for attribute
   certificates (RFC 5755) need it.
8. `deltaCRLIndicator` takes `baseCrlNumber`, which must be below `number`. `freshestCRL` takes distribution points
   with a fullName only, no reasons or crlIssuer, and never goes in a delta CRL (RFC 5280 5.2.6). Its points are
   checked on their own, so a refusal never suggests a field freshestCRL can't have.
9. `certificateIssuer` needs an `issuingDistributionPoint` with `indirectCRL: true`. In the options, each entry
   names its own issuer: an entry without `certificateIssuer` belongs to the CRL's issuer, whatever comes before it,
   because entries are sorted before they are written. A serial number is unique per issuer (RFC 5280 5.3.3), so
   the duplicate check is keyed on the issuer and the serial number. Issuers compare by their encoded GeneralNames,
   so spellings that encode the same (case in a DNS name, the string types of a directory name) are one issuer, and
   an explicit certificateIssuer equal to the CRL's issuer counts as the CRL's issuer. Today's check compares the
   names as given, which is approximate: the exact comparison, and the duplicate check following it, are part of the
   indirect implementation, deferred until a library writes certificateIssuer. The writer then puts certificateIssuer on every
   entry, in the sorted order, whose issuer differs from the entry before it, the first entry's "before" being the
   CRL's issuer. node-openssl-cert3 refuses certificateIssuer because `openssl ca` can't write it;
   node-pki-signer2 can implement it by this rule.
10. Extensions are issued in the order given, with the cRLNumber after them, as OpenSSL does. There is no
    `ordering` option: RFC 5280 recommends no order for CRL extensions.
11. A library that can't issue an option exactly refuses it itself, and node-pki-signer2's differential test lists
    those refusals.

## Consequences

- A CA has to count its CRL numbers before it can use these functions.
- Partitions, delta CRLs and indirect CRLs can be expressed now. Each library says which it issues.
- The encoding notes in `docs/library-notes.md` are the byte recipe a native signer follows to match OpenSSL.
- Years from 0000 are accepted, as `checkTime` does for certificates. That is older than this decision and not
  changed here.
