# ADR 0006: More parts typed

Status: accepted, 2026-12-28

Adds to ADR 0003, and changes what its decision 5 gives raw.

## Context

ADR 0003 types a part of a certificate or CSR when signing takes it and writes the same bytes. Everything else is raw.
Readers of real certificates and CSRs meet several raw parts often enough that each application would decode them
itself:

- the extensions AD CS and Windows clients write: certificate template information, template name, application policies
  and the SID of an account
- a SCEP challenge password longer than PKCS #9's 255 characters. SCEP servers hand out signed ones of several thousand
- the string type of a challenge password, which nothing in the result tells, so a CSR's password couldn't be written
  back to the same bytes
- a path length in a basicConstraints without cA, an extendedKeyUsage or certificatePolicies that lists an item twice,
  and a policy notice in a BMPString. Their meaning is plain, and they were raw only because signing refuses them
- an OCSP responder's no-check extension and the timestamps of Certificate Transparency logs

## Decision

1. **Six extensions get a name**, in options and in parse results, with the same rule of typed or raw as the others.
   They are never critical by default.

   | Name                           | Identifier              | DER written                                                                                                                              |
   | ------------------------------ | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
   | `microsoftTemplateInformation` | 1.3.6.1.4.1.311.21.7    | SEQUENCE { OID template, INTEGER majorVersion?, INTEGER minorVersion? }, versions from 0 to 4294967295. One INTEGER is the major version |
   | `microsoftTemplateName`        | 1.3.6.1.4.1.311.20.2    | BMPString or UTF8String by `encoding`                                                                                                    |
   | `microsoftApplicationPolicies` | 1.3.6.1.4.1.311.21.10   | as certificatePolicies                                                                                                                   |
   | `microsoftSid`                 | 1.3.6.1.4.1.311.25.2    | SEQUENCE { `[0]` { OID 1.3.6.1.4.1.311.25.2.1, `[0]` { OCTET STRING, the SID as text } } }                                               |
   | `ocspNoCheck`                  | 1.3.6.1.5.5.7.48.1.5    | NULL                                                                                                                                     |
   | `signedCertificateTimestamps`  | 1.3.6.1.4.1.11129.2.4.2 | OCTET STRING around RFC 6962's SignedCertificateTimestampList: 2 octets of length, then each timestamp with 2 octets of length           |

   A template name in another string type, a SID extension with several values and a timestamp of another version or with
   another hash or algorithm than SHA-256 with RSA or ECDSA stay raw. The poison extension of a precertificate stays raw
   too: a certificate with it is never used as one.

2. **They come last in the recommended order**, after subjectAltName. As custom extensions they were issued after the
   named ones, so a certificate with one of them keeps its order. Only the order among these and other custom
   extensions changes.
3. **A typed form says what the extension holds, even when signing refuses it.** Typed since this ADR, though signing
   refuses each as an option:

   - a basicConstraints with `ca: false` and a `pathLength`
   - an extendedKeyUsage, certificatePolicies, microsoftApplicationPolicies or tlsFeature with an item listed twice

   These are rules about which values may go together. Each value passes its own check, and writing the typed form gives
   the bytes read. A caller who asks for one makes a mistake, so the checks refuse it as before. A certificate that has
   one is what it is, and a reader that hides it behind `der` only makes the application decode it. `signOptionsFrom`,
   `csrOptionsFrom` and `signingExtension` give exactly these as `{ oid, critical, der }`, so they sign back to the same
   bytes. `refusedFormDer` writes that der, the only DER of an extension this package writes. Everything wrong in
   another way stays raw, an unknown field or an empty list for example, and so does one over 64 KiB, the most a der
   given to signing can have.

4. **A policy notice's text can be a BMPString**: `encoding: 'bmp'`, for text up to U+FFFF. RFC 5280 says CAs must not
   use it. It is an option all the same, as VisibleString already was, so that such a certificate signs back.
5. **The challenge password has its string type beside it.** A parse result gives `challengePasswordEncoding`, one of
   the seven types of `STRING_TAGS`, exactly when it gives `challengePassword`. `CreateCsrOptions.attributes` takes it,
   so a CSR made again has the same bytes in its password, or their DER where the CSR had its length or tag written
   longer, which reads as the same text, as in a subject (ADR 0003 decision 5). Readers give a string's characters whether or not its type
   allows them, as OpenSSL does, and clients do send an underscore in a PrintableString. Signing writes no such string,
   so `csrOptionsFrom` leaves the encoding out there: the password is the same text in the type createCsr chooses.
   Refusing instead would refuse a CSR that could be made again before. unstructuredName has no such field, since no
   protocol reads it.
6. **A challenge password holds up to 16,384 bytes as UTF-8**, `MAX_CHALLENGE_PASSWORD_BYTES`, in options and in parse
   results. PKCS #9's 255 characters is a bound OpenSSL doesn't check. node-openssl-cert3 hands the password to OpenSSL
   in an environment variable, which on Windows holds 32,767 characters, and OpenSSL's config takes values up to 64 KiB.
   The limit is below both. An empty password, one with a control character, one sent in pieces and several of them stay
   in `attributes.other`.

## Consequences

- An application that looked one of the six up by `{ oid }` finds it by `findExtension`, which takes both forms. One
  that searched the list for the identifier itself finds nothing. The README's list of what grows says so.
- Code that signs a typed extension from a parse result directly, not through `signOptionsFrom` or `signingExtension`,
  gets a refusal for the forms of decision 3. Before, it got der there.
- A repeated usage or a path length without cA is now visible to an application that checks what it reads. It has to
  decide what to do with one: RFC 5280 says a path length without cA means nothing.
- Each library reads and writes the six with its own code, so the differential tests between the two still find a
  mistake in either.
