# Notes for the two libraries

For whoever works on this package, node-openssl-cert3 (cert3 below) or node-pki-signer2 (signer2 below). Applications
need none of it. The reasons are in [the ADRs](adr/).

## Internal names

`node-pki-schema/internal` holds what only the two libraries need, with no stability promise
([ADR 0005](adr/0005-public-and-internal-names.md)):

- **Checks** - The ones an operation runs on all its options (`checkContent`, `checkCrl`, `checkSerialNumber`,
  `checkKeyAlgorithm`, `checkPassphrase`, `checkSignatureOptions`, `checkChallengePassword`,
  `checkChallengePasswordEncoding`), on one part
  (`checkGeneralNames`, `checkNameConstraints`, `checkPolicies`, `checkAccess`, `checkPoints`, `checkAttribute`,
  `checkGeneralName`) and the small ones they use (`checkFields`, `checkText`, `checkOid`, `checkRdn`, `checkTime`,
  `checkReasons`, `checkSid`, `checkTimestamps`, `holdsText`, `snapshot`, `checkSignal`, `shown`, `quoted`). `readKeyBlock` and `checkKeyDer` are the key reading
  behind `checkKeyReference`, and `errorCode` shows node:crypto's code the way its refusals do
- **Formatters** - `ipText`, `ipRangeText`, `serialText`, `readVersion`, `readTime`, `modulusBits`, `readStringValue`
  and `nameValueForm` make the text and forms both readers give from bytes, so they agree by construction
  ([ADR 0003](adr/0003-parse-result-shapes.md) decision 18). `ipOctets` writes an address or range back to its octets.
  `hasCutZeroLength` finds the one length form OpenSSL 3.5.0 to 3.5.8 refuse and 3.5.9 reads
  ([ADR 0003](adr/0003-parse-result-shapes.md) decision 25)
- **Naming** - `signatureAlgorithmFrom` and `publicKeyAlgorithmFrom`, so both readers name algorithms and keys alike,
  SLH-DSA's twelve parameter sets by NIST's names included
- **Timestamps** - `timestampText` and `timestampOctets` turn a Certificate Transparency timestamp's 8 octets into text
  and back ([ADR 0006](adr/0006-more-parts-typed.md))
- **Typed or raw** - `rawStandIn` and `withRawStandIns` give a general name or an extension as signing's checks should
  see it when a reader decides typed or raw ([ADR 0003](adr/0003-parse-result-shapes.md) decisions 5 and 22).
  `signingAttribute` and `signingExtension` turn one part of a parse result into what signing takes. `refusedFormDer` is the der `signingExtension` gives for an
  extension that is typed but that signing refuses so ([ADR 0006](adr/0006-more-parts-typed.md) decision 3). A reader
  that checks what `signingExtension` gives needs nothing of its own for these
- **CA or not** - `isCaConstraint` says whether a basicConstraints is a CA's, given by name or as der
- **Order and defaults** - `orderExtensions` sorts extensions by `EXTENSION_ORDER`, `defaultCritical` says which
  extensions are critical when the caller leaves `critical` out, and `naturalEncoding` which string type an attribute
  gets
- **Limits** - `SUBJECT_LIMITS` (sizes and characters per subject type, as OpenSSL's string table has them),
  `MAX_KEY_IDENTIFIER`, `MAX_SKIP_CERTS`, `MAX_DISPLAY_TEXT`, `MAX_PASSPHRASE_BYTES`, `MAX_KEY_ITERATIONS`,
  `MAX_KEY_WORK`, `MAX_SCRYPT_WORK`, `MAX_SHOWN`, `MIN_RSA_BITS`, `MAX_RSA_BITS`, `MAX_SERIAL_BYTES`,
  `MAX_CHALLENGE_PASSWORD_BYTES`, `MAX_TLS_VECTOR` and `MAX_DER_BYTES` (64 KiB for one raw element when signing)
- **Identifiers** - `ACCESS_METHOD_OIDS`, `POLICY_QUALIFIER_OIDS`, `SIGNATURE_ALGORITHM_OIDS`, `PSS_PARAMETERS`,
  `SLH_DSA_OIDS`, `STRING_TAGS` and `CRL_EXTENSION_OIDS`
- **Encoding notes for a native signer** - `checkSerialNumber` returns the value unsigned (`serialNumberContents` adds
  the zero octet DER needs), `checkValidity` returns times RFC 5280 issues as UTCTime from 1950 to 2049, a multi-valued
  RDN keeps its order here and is sorted when encoded, and a CRL reason's bit is its index in `CRL_REASONS` plus one
- **Name value oracle** - `node-pki-schema/fixtures/name-values.json` holds generated subject values and what OpenSSL
  3.5 did with each, the rows `nameValueForm` is tested on, for the readers' tests:
  `import oracle from 'node-pki-schema/fixtures/name-values.json' with { type: 'json' }`. Its types come with it
  (`NameValueOracle`), so TypeScript with `moduleResolution` `nodenext` checks the import without reading the rows. CI
  imports it this way from the packed package (`consumer/`). Its `cutZeroLengths` are the values OpenSSL 3.5.0 to 3.5.8
  refuse and 3.5.9 reads, with what the later one did

## Encoding notes for a native CRL signer

`checkCrl` returns what a signer writes, and these are the rules OpenSSL follows, so the bytes match:

- **Issuer** - The CA certificate's subject, its DER as it is. Always version 2. The PEM label is `X509 CRL`
- **Times** - thisUpdate, nextUpdate and revocationDate as `checkValidity` returns them, UTCTime from 1950 to 2049 and
  GeneralizedTime otherwise. invalidityDate is always GeneralizedTime
- **Numbers** - number, baseCrlNumber and serial numbers in lowercase hex without leading zero octets, `00` for zero.
  `serialNumberContents` gives their DER INTEGER contents
- **Entries** - Returned sorted by serial number as unsigned integers, stable, the order they are issued in. With none,
  revokedCertificates is left out. Each keeps its position in the entries given as `index`, so a signer that refuses an
  entry names it as `entries[index]`, the entry the caller wrote
- **Entry extensions** - reasonCode, then invalidityDate, both non-critical, then certificateIssuer, critical. With
  none, crlEntryExtensions is left out
- **Indirect CRLs** - An entry without certificateIssuer belongs to the CRL's issuer. Issuers compare by their encoded
  GeneralNames, so spellings that encode the same are one issuer, and a certificateIssuer equal to the CRL's issuer
  counts as the CRL's issuer. The duplicate check compares names as given for now, which is approximate, and follows
  this rule once a library writes certificateIssuer. In the sorted order the writer puts certificateIssuer on every
  entry whose issuer differs from the entry before it, and the first entry's "before" is the CRL's issuer
- **CRL extensions** - In the order given, then cRLNumber, non-critical, last. authorityKeyIdentifier holds only a
  keyIdentifier: the one given, or the CA certificate's subjectKeyIdentifier
- **issuingDistributionPoint** - False flags are left out (DEFAULT FALSE) and true is `ff`. onlySomeReasons is a minimal
  BIT STRING, a reason's bit being its index in `CRL_REASONS` plus one. nameRelativeToCRLIssuer is a SET OF sorted by
  encoding. Directory and relative names take the string types of a subject with stringEncoding `'default'`

## What stays in each library

A check that exists only because of how one library works stays in that library: cert3 keeps the refusals OpenSSL needs.
These are one string type per attribute type, ASCII directory names, the length of OpenSSL's command line, an
authorityKeyIdentifier listed before the subjectKeyIdentifier with `asGiven`, a self-signed authorityKeyIdentifier
without a subjectKeyIdentifier to copy, and attributes in a CSR with an empty subject. In CRLs they are the reasons
privilegeWithdrawn and aACompromise, an invalidityDate with any reason but keyCompromise or cACompromise, a revocation
date outside 1950 to 2049, an entry's certificateIssuer, and text outside ASCII in a nameRelativeToCRLIssuer. They are
the differences the differential test in signer2 asserts.

For the raw forms ([ADR 0003](adr/0003-parse-result-shapes.md)), cert3 writes what OpenSSL's config can write byte for
byte and refuses the rest, as its ADR 0007 describes:

- A name value given as `{ type, der }`, in a subject, a directory name or a CRL's relative name: OpenSSL makes a name's
  values from text only
- A general name given as `{ type: 'raw', der }`, wherever general names are: OpenSSL's config writes a general name
  only from its typed form. An x400Address or ediPartyName has no typed form, so in a certificate or CSR only the whole
  extension as `{ oid, critical, der }` works, and in a CRL it can't be issued
- An otherName value given as `{ der }` that ASN1_generate_nconf would write differently (cert3 names the reason), or
  that is nested more than 32 deep. In a CRL it can't be issued, since issuingDistributionPoint and freshestCRL are
  taken only by name
- A subjectKeyIdentifier or authorityKeyIdentifier given as der in 2 bytes or less in a certificate, which OpenSSL reads
  as `none` and leaves out
- In a self-signed certificate, an authorityKeyIdentifier by name without a keyIdentifier, beside a subjectKeyIdentifier
  given as der that isn't an OCTET STRING, which OpenSSL can't copy
- A CA certificate whose subjectKeyIdentifier isn't an OCTET STRING: OpenSSL 3.5.5 crashes signing a certificate with
  it, and a CRL whose authorityKeyIdentifier by name would copy it

Its other refusals that only OpenSSL needs:

- On Windows, `key.generate` with a passphrase that isn't ASCII and holds a line break or other control character, or is
  longer than 1023 bytes as UTF-8. OpenSSL there reads such a passphrase from standard input, as one line of at most
  1023 bytes. ASCII passphrases, and every passphrase on other systems, take the full 1024 bytes
- In `csr.parse`, a DER CSR and a CERTIFICATE REQUEST block with encryption headers (`Proc-Type: 4,ENCRYPTED`), both
  `UNREADABLE_INPUT` before OpenSSL runs. cert3 takes PEM only, and `openssl req` reads DER only when told to. For an
  encrypted block it asks for a passphrase it can't be given, so it would wait

A wrong passphrase for a key isn't among them. node:crypto opens the key in both libraries, and cert3 refuses it with
`INVALID_OPTION` and signer2's text, before OpenSSL runs ([ADR 0004](adr/0004-encrypted-key-cost-and-caller-values.md)).

## Not shared yet

These rules exist in cert3 only through OpenSSL, so signer2 must match them on its own until they move here:

- Subject types given as identifiers that OpenSSL's string table knows (2.5.4.99 is a NumericString, friendlyName and
  countryOfCitizenship are in it too): `checkSubject` takes any value and `naturalEncoding` has no answer for them.
  `signOptionsFrom` gives such a value as der, so a parse result signs back the same in both
- Key types OpenSSL signs with or refuses outside `generate`'s list (Ed448, DSA, SLH-DSA): `chooseSignature` calls them
  pure
- `attributes.unstructuredName` in a CSR, checked as text in cert3
- The order in which an operation runs its checks, which decides the refusal a caller sees when two options are wrong

## The name value oracle

`fixtures/name-values.json` records how `openssl x509` reads about 3,000 subject values, and a test holds
`nameValueForm` to it. `node scripts/name-value-oracle.mjs` writes it again with the OpenSSL on the path (3.5.0 to
3.5.8) and a Node that has 3.5.9 or later. Run it when the OpenSSL the readers follow changes.
