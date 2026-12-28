# Changelog

Before 1.0 a minor release can hold breaking changes, and they are marked here. The README says which unions grow
without that being a breaking change.

## 0.4.0, not released

Readers type more of what certificates and CSRs hold ([ADR 0006](docs/adr/0006-more-parts-typed.md)).

- New named extensions, for signing and in parse results: `microsoftTemplateInformation`, `microsoftTemplateName`,
  `microsoftApplicationPolicies`, `microsoftSid`, `ocspNoCheck` and `signedCertificateTimestamps`. A parse result gives
  them by name where it gave `{ oid, critical, der }`, so look them up with `findExtension`
- **Breaking**: with `ordering: 'recommended'` those six, given as `{ oid, critical, der }` too, come after
  subjectAltName and before other custom extensions. They kept the order given among the custom ones before
- **Breaking**: a parse result types a path length without `ca: true`, and a usage, policy or TLS feature listed twice. Signing
  refuses them as options, as before, and `signOptionsFrom` and `csrOptionsFrom` give them as der, so they sign back to
  the same bytes. A parse result's own extensions given to signing as they are were taken before, and are refused now
- A policy notice's `encoding` can be `'bmp'`, in parse results too, where such a notice made the whole extension raw
- `challengePasswordEncoding`, the string type of a challenge password, in `CreateCsrOptions` and in parse results
- A challenge password can have up to 16,384 bytes as UTF-8. It was 255 characters,
  and a parse result had a longer one in `attributes.other`
- For node-openssl-cert3 and node-pki-signer2: `MAX_CHALLENGE_PASSWORD` is `MAX_CHALLENGE_PASSWORD_BYTES` now, counted
  in bytes

## 0.3.0, 2026-12-26

The first version on npm, under the MIT licence. It holds the option types, checks and refusal texts, the parse-result
types and the tables that name things, as the versions below built them up.

- For node-openssl-cert3 and node-pki-signer2, **breaking**: what only they need moved to `node-pki-schema/internal`,
  which has no stability promise ([ADR 0005](docs/adr/0005-public-and-internal-names.md))
- **Breaking**: the type `SigningKey`, what `chooseSignature` takes, is `PublicKeyDetails` now, since it never held a key
- `findExtension`, `extensionName` and `extensionOid` take the extensions of a parse result too

## 0.2.0, not on npm

- CRL options: `CreateCrlOptions` and its checks, with partitioned and delta CRLs
  ([ADR 0002](docs/adr/0002-crl-options.md))
- Parse results: `ParsedCertificate`, `ParsedCsr` and their parts, the tables and formatters both readers use, and
  `signOptionsFrom` and `csrOptionsFrom` to sign a parse result again ([ADR 0003](docs/adr/0003-parse-result-shapes.md))
- Raw forms for signing: an attribute, a general name, an otherName value or a named extension given as der
- Private keys are read strictly, an encrypted one only within limits on what decrypting it costs, and `openCheckedKey`
  opens what was checked ([ADR 0004](docs/adr/0004-encrypted-key-cost-and-caller-values.md))
- `UNREADABLE_INPUT`, the error code of a certificate or CSR OpenSSL can't read

## 0.1.0, not on npm

- The option types, checks, refusal texts, order, limits and error codes, moved here from node-openssl-cert3
  ([ADR 0001](docs/adr/0001-one-home-for-shared-rules.md))
