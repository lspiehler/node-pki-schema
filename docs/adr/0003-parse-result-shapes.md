# ADR 0003: The parse-result shapes

Status: accepted, 2026-12-24. [ADR 0006](0006-more-parts-typed.md) types more parts than decision 5 says

## Context

Two readers are built on this package: a native DER reader in node-pki-signer2, built from node-pki-signer 0.5's parser
(its ADR 0007), and an OpenSSL reader in node-openssl-cert3. They must return exactly the same result for the same
certificate or CSR, and a parse result has to be a superset of what signing takes, so that a parsed certificate signs
back into the same certificate. ADR 0001 decision 6 planned to move the parser and the DER reader into this package. The
readers stay in the libraries instead.

## Decision

**The first rule: a parse fails only where OpenSSL fails.** A reader never fails on a certificate that `openssl x509`
3.5 reads, or a CSR that `openssl req` 3.5 reads (exit status 0). It fails with `UNREADABLE_INPUT` only where OpenSSL
refuses the input. Anything OpenSSL reads that a typed form can't hold comes back raw, as it was sent, so nothing is
dropped and no CSR a CA accepts today through OpenSSL is refused (as node-pki-signer ADR 0007 decided: read as OpenSSL
reads, nothing dropped). Where a raw part can't be written again, the round trip refuses it (`signOptionsFrom`,
`csrOptionsFrom`), never the parse. Every decision below follows this rule, and where one seems to disagree, the rule
wins.

1. **Types, tables and shared checks only.** This package holds the parse-result types, the tables both readers name
   things with, and the checks and helpers they share. The native DER reader lives in node-pki-signer2 and the OpenSSL
   reader in node-openssl-cert3. This supersedes ADR 0001 decision 6.
2. **A superset of the signing shapes.** `ParsedCertificate` and `ParsedCsr` start with what signing takes (subject,
   validity, extensions, `ordering: 'asGiven'`) in the same shapes, then add what the certificate or request also
   holds. Every default is filled in: `critical` on every extension, `ca` in basicConstraints, a user notice's
   `encoding` when it has an explicitText, an attribute's `encoding`, empty lists for `extensions`,
   `requestedExtensions` and `attributes.other`. Every hex string is lowercase.
3. **Subject values.** A reader gives each value of a subject or issuer as `nameValueForm` gives it, from the value's
   whole TLV as sent. It is one implementation both readers share of what OpenSSL 3.5 does with a name's value
   (ASN1_PRINTABLE, then the canonical form X509_NAME keeps), and it walks a string sent in pieces itself, so neither
   reader decides that on its own:

   | Value (tag number as decoded, so a high-tag form of a low number reads like the low form)                                                                                                                                                                                                                 | What a parse result gives        |
   | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- |
   | a primitive UTF8, Numeric, Printable, Teletex, IA5, Universal or BMP string that `readStringValue` reads                                                                                                                                                                                                  | `{ type, value, encoding }`      |
   | a constructed SEQUENCE (kept as sent, never looked into; an indefinite one is followed only to find its end, through indefinite elements nested to any depth, as OpenSSL's `asn1_find_end` does)                                                                                                          | `{ type, der }`, the TLV as sent |
   | a BIT STRING whose first content octet is 7 or less                                                                                                                                                                                                                                                       | `{ type, der }`                  |
   | ObjectDescriptor, EXTERNAL, REAL, EMBEDDED PDV, RELATIVE-OID, TIME, tag 15, CHARACTER STRING                                                                                                                                                                                                              | `{ type, der }`                  |
   | any of those strings or tags sent in pieces, when the joined content keeps its type's rule (whole characters, readable text, the BIT STRING rule)                                                                                                                                                         | `{ type, der }`                  |
   | everything else: another tag number (OCTET STRING, VisibleString, a SET, a tag from 31 up), another class, a primitive SEQUENCE, an empty BIT STRING or one starting above 7, text `readStringValue` can't read, BER OpenSSL refuses (pieces nested more than 5 deep, a missing or stray end-of-contents) | refused                          |

   Pieces are joined as OpenSSL's `asn1_collect` joins them: a piece of any tag and class, a constructed piece followed
   up to 5 deep, an indefinite one ended by end-of-contents octets. Text is what OpenSSL's `ASN1_STRING_to_UTF8` makes
   of the octets: one character per octet for the one-octet types, two octets per character with no surrogates for
   BMPString (UCS-2), four for UniversalString. A high-tag or BER-length form of a string is given as text like the
   short form, and like other BER it is written in DER when signed again. Refused means: in a subject or issuer the
   parse fails, since OpenSSL then refuses the certificate (or CSR); in a directory name inside an extension the name
   comes back raw (`{ type: 'raw', der }`), since OpenSSL still reads the certificate. `type` is the name from
   `SUBJECT_OIDS` where it has the identifier, otherwise the identifier.

   The table isn't derived by hand. `scripts/name-value-oracle.mjs` runs `openssl x509` over about 3,000 generated
   subject values (every one-octet identifier, the high-tag form of every universal tag number, several contents each:
   valid and invalid for the primitive rule, empty, pieces of several tags, nested, joined content valid and invalid,
   BER lengths, indefinite SEQUENCEs nested up to 1,000 deep with ends missing, extra or stray and definite elements inside) and writes `fixtures/name-values.json`, which records what OpenSSL did with each. A test holds
   `nameValueForm` to every row, and to OpenSSL's text where it prints one plainly. When the OpenSSL the readers follow
   changes, the script is run again.

4. **The signing shapes take what parse gives raw.** For a parse result to sign back, signing takes four forms the
   design gives and node-openssl-cert3 0.2 doesn't yet: an attribute as `{ type, der }`, a general name as
   `{ type: 'raw', der }` (any of the nine forms, by its context tag), an otherName value as `{ der }`, and a named
   extension given as `{ oid, critical, der }`. The checks take them, so the refusal that told a caller to write a
   named extension by its name is gone. A library that can't write one of them yet refuses it with a refusal of its
   own, which the differential test in node-pki-signer2 lists.
5. **Typed or raw, exactly.** A part is typed exactly when it passes its own check (`checkAttribute`,
   `checkGeneralName`, `checkExtension`, once its subjects are made signable as `signOptionsFrom` makes them) and
   writing it as the table below says gives the bytes the certificate holds. Otherwise the smallest part around it
   that has a raw form is raw, holding the bytes as sent: an otherName's value (`{ der }`), then the general name
   (`{ type: 'raw', der }`), then the whole extension (`{ oid, critical, der }`). A part with no raw form of its own (a
   key usage, a policy, a distribution point) makes the whole extension raw. The bytes compared are the extnValue's
   content. So an authorityKeyIdentifier with an issuer and serial number, a CRL distribution point with a relative
   name, a name constraint with a minimum and a basicConstraints with an explicit
   cA FALSE all come back raw. Both readers apply the same rule to the same bytes, so they make the same choice. A raw
   form in a parse result holds whatever OpenSSL read: an extnValue that isn't one DER element (`68656c6c6f`, empty,
   two elements, a BER length, universal tag 0), BER inside a name, more than `MAX_DER_BYTES`. The signing checks still
   ask for one DER element of at most 64 KiB, so `signOptionsFrom` refuses such a part (decision 6), and the parse
   never does. Rules about the list as a whole (an extension twice, a CA-only extension without basicConstraints ca
   true) never make a part raw: such a result is given as read, and signing refuses it with its usual message.
   Since ADR 0006 a policy notice in a BMPString is typed, which was raw before, and so are a path length without cA and a list with an item
   twice, which `signOptionsFrom` gives as der.

   What signing writes, so what a typed form stands for (every INTEGER minimal, every BIT STRING without trailing zero
   bits and with its unused-bits count as small as it can be):

   | Part                        | DER written                                                                                                                                                                                                                                                     |
   | --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | `critical`                  | not written when false, `ff` when true (decision 17 for other encodings)                                                                                                                                                                                        |
   | basicConstraints            | SEQUENCE, cA BOOLEAN `ff` only when true, pathLenConstraint INTEGER when given                                                                                                                                                                                  |
   | keyUsage, a point's reasons | BIT STRING, minimal                                                                                                                                                                                                                                             |
   | extendedKeyUsage            | SEQUENCE OF OBJECT IDENTIFIER, in the order given                                                                                                                                                                                                               |
   | subjectKeyIdentifier        | OCTET STRING                                                                                                                                                                                                                                                    |
   | authorityKeyIdentifier      | SEQUENCE holding `[0]` keyIdentifier alone                                                                                                                                                                                                                      |
   | dns, email, uri             | `[2]`, `[1]`, `[6]` IA5String content; ip `[7]` 4 or 16 octets; registeredId `[8]`                                                                                                                                                                              |
   | dirName                     | `[4]` around a Name: each RDN a SET in DER order                                                                                                                                                                                                                |
   | otherName                   | `[0]` SEQUENCE { OID, `[0]` value }: utf8 0x0c, ia5 0x16, printable 0x13, bmp 0x1e, octetString 0x04, utcTime 0x17, generalizedTime 0x18                                                                                                                        |
   | permanentIdentifier         | only under 1.3.6.1.5.5.7.8.3: SEQUENCE { UTF8String identifierValue?, OID assigner? }                                                                                                                                                                           |
   | certificatePolicies         | qualifiers in the order given: cps IA5String, userNotice SEQUENCE { noticeRef?, explicitText? }, noticeRef SEQUENCE { IA5String organization, SEQUENCE OF INTEGER noticeNumbers }, explicitText UTF8String, VisibleString or (ADR 0006) BMPString by `encoding` |
   | crlDistributionPoints       | DistributionPoint { `[0]` `[0]` fullName?, `[1]` reasons?, `[2]` crlIssuer? }                                                                                                                                                                                   |
   | authorityInfoAccess         | SEQUENCE { OID, GeneralName } each                                                                                                                                                                                                                              |
   | tlsFeature                  | SEQUENCE OF INTEGER                                                                                                                                                                                                                                             |
   | nameConstraints             | `[0]` permitted, `[1]` excluded, each subtree's base alone (no minimum or maximum)                                                                                                                                                                              |
   | policyConstraints           | `[0]` requireExplicitPolicy, `[1]` inhibitPolicyMapping, IMPLICIT INTEGERs                                                                                                                                                                                      |
   | inhibitAnyPolicy            | INTEGER                                                                                                                                                                                                                                                         |

   A noticeRef with an empty list of notice numbers is read with `noticeNumbers` left out, which signing writes as that
   empty list again. An IP range is typed only when its mask is a prefix (`ipRangeText`).

   A general name's own check depends on where it is: in a subjectAltName it is `checkExtension` on a subjectAltName
   holding that name alone, in a distribution point or authorityInfoAccess `checkGeneralName` (decision 24 says why),
   and a nameConstraints base has the check of its own extension.

6. **Turning a result back into options.** `signOptionsFrom` gives the subject, validity, extensions and
   `ordering: 'asGiven'` of a certificate, the subjectKeyIdentifier's value included, so the subject key keeps its
   identifier. It leaves out the serial number, issuer, public key, signature algorithm and the
   authorityKeyIdentifier's value, which signing computes from the CA it is given. A raw authorityKeyIdentifier passes
   through as it is, with the old issuer's identifier: a caller who signs with another CA replaces it. A version 1 or 2
   certificate signs again as version 3, the one the signers write, and any other version (or a `versionDer`) is
   refused. Refused too, never dropped: unique identifiers, as `csrOptionsFrom` refuses an attribute it can't write, a
   time in `notBeforeDer` or `notAfterDer` (decision 10), a raw part that isn't one DER element of at most 64 KiB
   (decision 5), a field a typed extension, name, point or constraint doesn't have, and an attribute with both `der`
   and a value. A text value signing would refuse or can't write as text (a
   countryName in a UTF8String, a commonName over 64 characters, a TeletexString) becomes `{ type, der }`
   (`signingAttribute`, `stringValueDer`), wherever a subject is, so the certificate comes out the same. So does a
   text value of a type outside `SUBJECT_OIDS`, whose string rules only OpenSSL's string table knows. Raw parts pass
   through. `csrOptionsFrom` gives the content createCsr takes. A result that isn't one (a field it doesn't have, a
   list that isn't a list, a function) is refused in step `convert parse result`. The input is never changed and the
   options share no objects with it.
7. **Signature algorithms.** `ParsedSignatureAlgorithm` is typed like the signature choice: `pkcs1`, `ecdsa` and `pss`
   with a hash, and `pure` with the key's name (Ed25519, Ed448, the ML-DSA names, and the twelve SLH-DSA parameter
   sets by NIST's names, `SlhDsaAlgorithm`), only for the exact encodings both signers write (NULL parameters for
   PKCS #1, none for ECDSA and the pure schemes, the Baseline Requirements' parameters for PSS). Anything else is
   `{ scheme: 'other', oid, parameters? }`, so nothing is taken for something it isn't. Both readers name an
   algorithm with `signatureAlgorithmFrom`, which throws on an identifier that isn't one in canonical dotted form, as
   `signatureAlgorithmIdentifier` throws on an algorithm it can't write. A certificate gives the signature field inside
   its signed part, which the signature covers. One that differs from the algorithm outside the signed part isn't
   reported: OpenSSL then fails to verify the certificate, and that is where a caller learns it.
8. **Public keys.** `ParsedPublicKey` is the key's type as generate names it (`RSA` with bits, `EC` with a curve,
   `ED25519`, the ML-DSA names), plus `RSA-PSS`, `ED448`, the twelve SLH-DSA parameter sets by NIST's names and curves
   outside generate's list, and `der`, the
   SubjectPublicKeyInfo in hex. Hex DER like every other `der` here, rather than PEM: a caller makes PEM or a KeyObject
   from it in one call. `der` is the SubjectPublicKeyInfo as the certificate or CSR holds it, inside the signed part,
   not as OpenSSL would encode the key again (node-pki-signer ADR 0007's amendment re-encodes the key it signs, which
   is a signing rule, not a reading one). A curve outside `CURVE_OIDS` is given as its identifier, and an EC key with
   explicit parameters, a key that signs without a separate hash given with parameters, or an unknown algorithm as
   `{ algorithm: 'other', oid }`. Both readers name a key with `publicKeyAlgorithmFrom`, and an RSA key's bits are the
   modulus's significant bits (`modulusBits`), as OpenSSL counts them. An RSA key OpenSSL can't size (key bits it can't
   load, a zero modulus, which `modulusBits` refuses) is `{ algorithm: 'other', oid }`, and the certificate is still
   read, as OpenSSL reads it.
9. **No fingerprints and no whole DER.** A caller hashes the bytes it holds. A reader of BER input writes back other
   bytes than it was given (node-pki-signer ADR 0007), so a fingerprint in the result would need a rule of its own for
   little use.
10. **Other certificate fields.** `version` is `readVersion` of the version INTEGER: the DER's number plus one, so 1, 2
    or 3 for the versions RFC 5280 defines, and any other number as it is (OpenSSL reads any and prints it as
    Unknown). One beyond a safe integer is given as `versionDer`, the INTEGER's content, with `version` left out.
    `serialNumber` is `serialText` of the content: lowercase hex without leading zero octets, `00` for zero and `-`
    before the magnitude for a negative one, which isn't DER but OpenSSL reads (`ff` is `-01`). An INTEGER with a
    needless leading octet, as serial or version, makes the parse fail, as OpenSSL refuses it. The version 2 unique
    identifiers, which RFC 5280 CAs never write, come back as the whole field in hex. `validity` gives two times as
    signing takes them (`readTime`): the moment in UTC to the second, any offset applied and a fraction of a second
    dropped, as OpenSSL reads them. When a time isn't written as signing writes it (UTCTime YYMMDDHHMMSSZ for the years
    1950 to 2049, GeneralizedTime YYYYMMDDHHMMSSZ otherwise, RFC 5280 4.1.2.5), `notBeforeDer` or `notAfterDer` holds
    the field's whole TLV, so nothing is lost and `signOptionsFrom` refuses rather than change it. Where OpenSSL reads
    the certificate but prints the time as "Bad time value" (month 13, February 30, hour 24, second 60, a lowercase z,
    a trailing space, an offset that moves the time outside the years 1900 to 9999), the moment is left out and only
    its TLV is given: that is the one case a `ParsedValidity` time is missing. Only a time OpenSSL refuses as it decodes
    (a UTCTime shorter than 13 characters, a GeneralizedTime shorter than 15) makes the parse fail. `openssl verify`
    refuses every time that isn't canonical (error 13, format error in the notBefore field, run with 3.5.5 for an
    offset, a fraction and a bad month), which is a reason not to issue them again, not a reason to fail the parse.
11. **CSR attributes.** `challengePassword` and `unstructuredName` come back as text when the CSR has the attribute
    once, with exactly one value, of one of the seven string types in `STRING_TAGS` that `readStringValue` reads, and
    `checkChallengePassword` or `checkText` takes it. Otherwise every copy of it stays in `attributes.other` as
    `{ oid, values }` with each value's TLV in hex, as does every other attribute. An attribute with no value stays
    there with `values: []`, since `openssl req` 3.5.5 reads such a CSR. A CSR's `version` is `readVersion` of its INTEGER, as for a
    certificate: `openssl req` reads any version and refuses only an INTEGER with a needless leading octet, so one
    beyond a safe integer is `versionDer`, and `csrOptionsFrom` refuses any version but 1. A challenge password is a secret, and `other`
    can hold one: the types say so, and a result is never logged whole.
12. **Requested extensions.** They are read as OpenSSL 3.5 reads them (`X509_REQ_get_extensions`, run with 3.5.5): the
    first PKCS #9 extension request (1.2.840.113549.1.9.14) is used when it holds an extension. When there is none, or
    it holds an empty list, the first of Microsoft's (1.3.6.1.4.1.311.2.1.14) is used the same way. Of an attribute
    with two values, the first is read. When the extension request used has no value, its value isn't a SEQUENCE or
    its extensions can't be read, OpenSSL reads the CSR with no extensions and doesn't look at Microsoft's, so
    `requestedExtensions` is empty, and the attribute stays in `other`. `requestedExtensionsFrom` says which attribute
    the extensions came from, and is left out when they are empty. The attribute used isn't repeated in `other`,
    except that one with more than one value stays there whole (its first value read, every value kept). Any other
    extension request (a second copy, an empty one, one not consulted) stays in `other` and never fails the parse, so
    nothing is dropped and nothing is merged. They stay apart from a certificate's extensions: a caller decides on
    purpose what a request may set. Each extension is typed or raw by decision 5 with no target, so an
    authorityKeyIdentifier in a request is typed, and createCsr refuses it when the request is made again.
    node-pki-signer 0.5's reader doesn't fall through to Microsoft's when the PKCS #9 extension request is empty;
    OpenSSL 3.5.5 does, and the readers follow OpenSSL.
13. **A CSR made again.** `csrOptionsFrom` gives the same content, not every byte: createCsr writes PKCS #9's extension
    request and chooses the attributes' string types by `stringEncoding`. An attribute in `other` is refused, never
    dropped, so a caller removes it on purpose.
14. **Shared tables.** Both readers name things from the same tables: `SUBJECT_OIDS`, `EXTENSION_OIDS`,
    `EXTENDED_KEY_USAGE_OIDS`, `KEY_USAGES` and `TLS_FEATURES` as before, and new `ACCESS_METHOD_OIDS`,
    `POLICY_QUALIFIER_OIDS`, `OTHER_NAME_OIDS`, `CSR_ATTRIBUTE_OIDS`, `STRING_TAGS`, `SIGNATURE_ALGORITHM_OIDS`,
    `PSS_PARAMETERS`, `PUBLIC_KEY_OIDS` and `CURVE_OIDS`. An otherName's value kind comes from its content, with one
    exception: `permanentIdentifier` is typed only under its own identifier, 1.3.6.1.5.5.7.8.3 (`checkGeneralName`
    refuses it under any other). `OTHER_NAME_OIDS` otherwise only names the type.
15. **CRL parse results later.** The options that make a CRL are in ADR 0002. Reading a CRL comes later in all
    three packages, and its result will reuse these parts (names, extensions, signature algorithm, the formatters,
    `readTime` for its times) beside the certificate and CSR types.
16. **What OpenSSL refuses is refused, and only that.** By the first rule, the parse fails where OpenSSL refuses the
    input and nowhere else: what node-pki-signer ADR 0007's amendment lists for PEM and BER, a subject or issuer value
    decision 3 refuses, an INTEGER (serial number, version) with a needless leading octet, and a time too short to
    decode. A reader fails with its own error, with code `UNREADABLE_INPUT` (new in 0.2) and step
    `PARSE_STEPS.certificate` (`parse certificate`) or `PARSE_STEPS.csr` (`parse CSR`). Its message is the reader's own
    and never quotes the input: the code and step are what callers branch on and what the two readers share. A
    `Refusal` stays `INVALID_OPTION`: it is for options, and `signOptionsFrom` and `csrOptionsFrom` refuse with it in
    step `convert parse result`.
17. **critical as sent.** An extension's `critical` written as an explicit FALSE, or as TRUE in another octet than
    `ff`, isn't DER, but OpenSSL reads it (as false and as true). A reader gives the boolean, and the extension is typed
    or raw by its extnValue alone, since the raw form has no place for the encoding either. Signing the result again
    writes DER, as it does for BER elsewhere in the signed part.
18. **Shared formatters.** Text that both readers make from bytes is made by one function here, so they agree by
    construction: `ipText` (dotted IPv4, IPv6 as RFC 5952 section 4 writes it, an IPv4-mapped address as
    `::ffff:192.0.2.1` per section 5), `ipRangeText` (address/prefix, throwing when the mask isn't a prefix, which
    makes the constraint raw), `serialText`, `readTime`, `modulusBits` and `readStringValue`. Each throws a
    `RangeError` on input it can't format, and the reader then makes the part raw (or, for `serialText`, `readVersion`
    and `readTime`, fails the parse where OpenSSL refuses), as decisions 5 and 16 say. `nameValueForm` (which returns
    the value as text or der, or nothing where OpenSSL refuses) and `readVersion` belong here too.
19. **Never look an extension up by name alone.** A named extension can be given as `{ oid, critical, der }`, so every
    rule that looks one up does it by name or identifier: `extensionName`, `extensionOid` and `findExtension`, which
    the checks, `orderExtensions` and both libraries use. The CA-only rule reads a raw basicConstraints for its cA
    (`isCaConstraint`: any value other than zero is true, as OpenSSL reads it) and refuses, with a text, one it can't
    read.
20. **One string type per attribute type.** node-openssl-cert3 writes every attribute of one type in one string type,
    across the subject and every directory name. So `signOptionsFrom` walks the subject, then the extensions in order
    (subjectAltName's names, a distribution point's fullName then crlIssuer, an access location, permitted then
    excluded constraints), and the first attribute of each type it gives as text sets that type's string type. A later
    one of the same type in another string type is given as `{ type, der }`.
21. **Guards.** These are checks on options, so they apply to signing and to the round trip, never to parsing.
    `isOneDerElement` refuses universal tag 0 (no value has it) and anything over `MAX_DER_BYTES`, 64 KiB for one
    element, so a raw form can't carry a megabyte into a certificate, and it reads only the header to say so. Every
    raw-form refusal goes through `checkDerElement`, which says which of the three is why: the size, the tag, or not
    one minimal element. `stringValueDer` and `readStringValue` refuse a string type outside `STRING_TAGS`, content
    that isn't hex and a lone surrogate. An otherName's `{ der }` is the value alone, so one that starts with the `[0]`
    around it is refused. A raw name with a tag that isn't one of the nine forms, the constructed bit included, is
    refused with its own text.

22. **Helpers both readers need.** What both readers did the same way, with nothing to read on its own, is here once,
    so neither keeps a copy: `rawStandIn` and `withRawStandIns` give a general name or an extension as signing's
    checks should see it when decision 5 decides typed or raw, every raw part replaced by a small stand-in, and
    `ipOctets` writes an address or range back to its octets, the inverse of `ipText` and `ipRangeText`, for the
    write-back decision 5 compares. `NamedExtension` is the type `withRawStandIns` takes, so a reader needs no alias
    of its own. Reading stays each reader's own, so the two remain a differential. The oracle
    `nameValueForm` is held to, `fixtures/name-values.json` (decision 3), ships as
    `node-pki-schema/fixtures/name-values.json`, so the readers' tests read the rows this package is tested on
    instead of copies that fall behind. It holds generated subject values and what OpenSSL 3.5 did with each, no
    secret, about 23 KB compressed. Its types come with it (`fixtures/name-values.d.ts`, `NameValueOracle`), so an
    import of it with `{ type: 'json' }` typechecks with the readers' compiler options and TypeScript never reads the
    rows. CI installs the packed package in a consumer with those options, imports it so, typechecks and runs it.
23. **SLH-DSA named (0.2).** `PUBLIC_KEY_OIDS` and `SIGNATURE_ALGORITHM_OIDS` hold the twelve SLH-DSA
    identifiers (`SLH_DSA_OIDS`), so a key or a signature that was `other` is now named. `SIGNING_KEY_OIDS` is
    `PUBLIC_KEY_OIDS`: every key a parse result names signs, and no other. An Ed448 signature (1.3.101.113 with no
    parameters, RFC 8410) is `pure` too, as its key was already named, so every signing key's own signature is. `ParsedValidity` is exported, the one parse
    type the entry point left out.
24. **`copy` and `move` are refused only as emails of a subjectAltName.** There OpenSSL reads them as instructions to
    copy or move the subject's emailAddress, so it can't issue them. In every other place it writes them as they are
    (checked with OpenSSL 3.5.5: nameConstraints, crlDistributionPoints' fullName and crlIssuer, authorityInfoAccess
    and issuerAltName with `openssl req -x509`, issuingDistributionPoint and freshestCRL with `openssl ca -gencrl`), so
    they are taken there. OpenSSL's config has no form for a CRL entry's certificateIssuer, which takes them too: it is
    a name like the others, and OpenSSL reads it. `checkExtension` holds the rule, for subjectAltName, and
    `checkGeneralName` alone doesn't refuse them. So a reader must check a name by where it is (decision 5): such an
    email is raw in a subjectAltName, where signing refuses it typed, and typed anywhere else, since
    node-openssl-cert3 can't write a raw name and would refuse to sign again what OpenSSL issued. When this was
    decided both readers checked the names of a distribution point and of authorityInfoAccess as a subjectAltName's too,
    and gave it raw there (nameConstraints, whose bases have a check of their own, had it typed). Pinning this version
    doesn't change that: each reader has to, and both together, since they must give the same result.
25. **A name value given as der is one every OpenSSL 3.5 reads in a name.** `checkAttribute` refuses a `der` for which
    `nameValueForm` (decision 3) gives nothing: a type no name holds for OpenSSL (NULL, INTEGER, OCTET STRING,
    VisibleString, a SET, a context tag), or content that isn't valid for its type (invalid UTF-8, half a BMP
    character, pieces that don't join or nest too deep). With such a value in the subject OpenSSL can't load the
    certificate or CSR at all, so signing would issue what OpenSSL refuses. `checkDerElement` still comes first, so
    BER is refused as before. Text given as der (`0c0161`) stays allowed, whatever string type and size, as a parse
    result needs.
    One class is refused though `nameValueForm` reads it: a string sent in pieces with a zero length in the long form
    that ends right at the end of its container (`2c030c8100`). OpenSSL 3.5.0 to 3.5.8 can't load a certificate with
    one in its subject and 3.5.9 can (run with 3.5.5 and 3.5.10), and what is issued has to load on every 3.5.
    `hasCutZeroLength` finds it, here once for the libraries, and `fixtures/name-values.json` lists such values apart
    (`cutZeroLengths`), since its other rows hold for every 3.5. The readers still read them, as 3.5.9 does. So a
    parse result with one can't be signed as it is, like the indefinite forms: give the value again in one piece, or
    in an extension give the name or the extension raw.
    The same rule holds for every name value: in every directory name (in a certificate's, CSR's or CRL's extensions
    and in a CRL entry's certificateIssuer) and in a CRL's relative name. In a directory name OpenSSL loads the
    certificate or CRL but can't read the extension: `openssl x509 -text` dumps its bytes, and `openssl verify`
    rejects a certificate with one in subjectAltName, nameConstraints or crlDistributionPoints (it reads no
    authorityInfoAccess). With one in a CRL's issuingDistributionPoint, `openssl verify -crl_check` passes over the
    scope of the CRL and takes it as covering everything, and with one in an entry's certificateIssuer it takes the
    entry as the CRL issuer's own and calls that issuer's certificate revoked. A relative name isn't read as a whole
    name, so OpenSSL reads some values there that it refuses in a directory name: text that isn't valid (`0c01ff`,
    printed as `\FF`), but not a wrong type or half a BMP character. They are refused all the same, since a CRL
    with one is of no use: `openssl verify -crl_check` keeps to its scope, but fails on a certificate whose
    distribution point has the same relative name ("unspecified certificate verification error"). A typed directory
    name stands for a name OpenSSL reads. For any other bytes there is the raw form, `{ type: 'raw', der }` or the whole extension as
    `{ oid, critical, der }`, which is what a reader gives for a name `nameValueForm` can't read, so a certificate that
    holds one still signs again.
    No parse result changes, as every der a reader gives in a name comes from `nameValueForm`. But the stand-in for
    an attribute's der (decision 22) has to be a value a name can hold: `rawStandIn` used a NULL (`0500`), which
    `checkAttribute` now refuses, and gives an empty SEQUENCE (`3000`) instead.

## Consequences

- With decision 25, a reader that keeps its own copy of the stand-ins with `0500` for an attribute would give every
  directory name that holds a der value raw. It must take `rawStandIn` and `withRawStandIns` from here in the same
  change that pins this version.
- Decision 23 widens `PureAlgorithm` (SLH-DSA and Ed448) and `PublicKeyAlgorithm` (SLH-DSA). A reader names keys and
  algorithms with `publicKeyAlgorithmFrom` and `signatureAlgorithmFrom`, so it gives the new names once it pins this
  version, and its tests that expected `other` for an SLH-DSA key or signature, or an Ed448 signature, change. Code that switches over the names to the end
  needs the new cases.

- Both libraries must write or refuse the four raw forms when they take 0.3.0, and some refusal texts change: the name
  types now end with `raw`, the otherName kinds with `der`, an attribute's options with `der`, a named extension
  written as `{ oid, critical, der }` is taken, and a raw name has two texts (not one element, a tag that isn't a
  name's).
- Breaking for node-openssl-cert3: a permanentIdentifier under another oid than 1.3.6.1.5.5.7.8.3 is refused; a raw
  element with universal tag 0 or over 64 KiB is refused; a CA-only extension given by identifier needs a CA
  basicConstraints; a raw basicConstraints that isn't one is refused beside a CA-only extension. Its extension lookups
  by name must use `findExtension`, and it casts an otherName value to a known kind, so `{ der }` compiles there and
  must be handled before it reaches the config.
- `Attribute` is now a union of `TextAttribute` and `DerAttribute`, so code that reads `.value` narrows first, and
  `naturalEncoding` takes `{ type, value }`. `checkGeneralName` asserts its input: call it on the signable copy, or a
  `ParsedGeneralName` variable is narrowed to `GeneralName` afterwards.
- `ParsedCertificate.version` is a number, left out for `versionDer` beyond a safe integer, and `validity` may carry
  `notBeforeDer` and `notAfterDer`, with its time left out where OpenSSL prints Bad time value.
- Deliberate differences from OpenSSL: none in what is read or refused. The readers' results differ from OpenSSL's
  text where these shapes say so (RFC 5952 IP addresses, `-01` for a negative serial, times in RFC 3339), and both
  readers refuse alike what decision 16 lists, which is what OpenSSL refuses.
- Differences from node-pki-signer 0.5's parser that a reader author must know: the result shapes are new
  (this ADR, not node-openssl-cert2's `data`, and none of its quirks such as text cut at the first `:`); a CSR attribute
  with no value is kept in `other` (0.5 fails, OpenSSL reads it); an extension request that is empty falls through to
  Microsoft's (0.5 doesn't) and one OpenSSL can't use gives no extensions and stays in `other`; a value in a directory
  name that OpenSSL can't load makes the name raw; nothing is cut off or dropped where 0.5 put an extension in
  `unrecognized.extensions`, since a raw extension is in `extensions` in its place; the subjectAltName critical flag
  0.5 lacks is there; the public key is the SubjectPublicKeyInfo as sent (decision 8).
- A result signs back to the same certificate except where the signed part itself isn't canonical. A time written
  otherwise than signing writes it, an RDN whose values aren't in DER order, an explicit critical FALSE and BER
  encodings are written as DER when signed again (a time is refused by `signOptionsFrom` instead, decision 6).
  Results that break a rule about the whole list (decision 5) don't sign back at all.
- A raw form in a parse result can hold bytes the signing checks refuse (decision 5), so a raw form isn't proof that
  the part can be signed: `signOptionsFrom` says so first.
- If either library adds a check that a raw named extension decodes, it goes here first, with one text for both, so the
  libraries keep refusing alike. Until then an application finds a raw form that doesn't decode by signing with it.
- Proof belongs to the readers: they are tested against each other, against OpenSSL and against a corpus of certificates
  and CSRs. This package tests the shapes, tables and helpers on their own, with golden examples, and the formatters
  with cases checked against OpenSSL 3.5.5.
