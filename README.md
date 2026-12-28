# node-pki-schema

The X.509 option types, option checks and refusal texts, extension order, limits and error codes that
[node-openssl-cert3](https://github.com/lspiehler/node-openssl-cert3) and
[node-pki-signer2](https://github.com/lspiehler/node-pki-signer2) share, and the shape of what they read from a
certificate or CSR. Both libraries take the same options and refuse the same mistakes with the same code and message,
whichever one signs, and read the same certificate into the same result.

This package signs and reads nothing itself, and both libraries install it for you. Install it as well to check options
before they are used, to name the types, or to turn a parsed certificate back into options.

## Install

```sh
npm install node-pki-schema
```

It needs Node.js 24.11 or later, is an ES module and has no runtime dependencies. TypeScript needs `@types/node` and
`moduleResolution` `nodenext` or `bundler` (tested with TypeScript 5.9).

## First call

A check returns when the value is right and throws a `Refusal` when it isn't. It takes the step first, the name of the
operation, which the message starts with:

```js
import { Refusal, checkSubject } from 'node-pki-schema';

const subject = [[{ type: 'countryName', value: 'USA' }], [{ type: 'commonName', value: 'www.example.com' }]];

try {
  checkSubject('sign certificate', 'subject', subject);
} catch (error) {
  if (!(error instanceof Refusal)) throw error;
  console.log(error.code); // INVALID_OPTION
  console.log(error.message); // sign certificate: subject[0][0].value must be exactly 2 characters for countryName
}
```

The checks an application can call:

| Check                                             | What it takes and returns                                                              |
| ------------------------------------------------- | -------------------------------------------------------------------------------------- |
| `checkSubject(step, path, subject)`               | A subject                                                                              |
| `checkExtensions(step, path, extensions, target)` | A list of extensions, for a `'certificate'` or a `'request'` (the target)              |
| `checkExtension(step, path, extension)`           | One extension alone. Returns its object identifier                                     |
| `checkValidity(step, validity)`                   | `notBefore` and `notAfter`. Returns both as YYYYMMDDHHMMSSZ                            |
| `checkKeyReference(step, path, key)`              | A private key in PEM, with its passphrase. Returns what `openCheckedKey` opens it from |

## What is refused

A refusal says what is wrong, names the option and ends with the fix where there is one. Each library turns it into its
own error with the same code and message. The checks above refuse, among others:

- **Unknown fields** - One the option doesn't have, such as a misspelt name
- **Subject values** - A text outside its type's limits (a countryName is exactly 2 characters, a commonName at most
  64), in characters its type can't hold, or with a control character
- **Names in extensions** - A malformed IP address or object identifier, and a DNS name, email or URI that is empty, has
  a control character or isn't ASCII. **Their syntax isn't checked**: a subjectAltName takes `a..b` as a DNS name
- **Name constraints** - A malformed host name or mailbox, and an IP range with bits beyond its prefix
- **Lists of extensions** - An extension given twice, a CA-only one (`nameConstraints`, `policyConstraints`,
  `inhibitAnyPolicy`) without `basicConstraints` with `ca: true`, and an `authorityKeyIdentifier` in a request
- **Validity** - A time that isn't a real UTC time to the second, and an end that isn't after the start
- **Keys that can't sign here** - Anything but RSA with two primes and up to 16,384 bits, EC on P-256, P-384 or P-521,
  Ed25519, Ed448, ML-DSA and SLH-DSA, and PEM that isn't as OpenSSL writes it
- **Encrypted keys that cost too much** - More than 2,000,000 iterations (fewer with a slower hash), scrypt beyond
  `N * r * p` = 262,144, and an encryption scheme, hash or cipher that
  [ADR 0004](docs/adr/0004-encrypted-key-cost-and-caller-values.md) doesn't list

The two libraries check the rest of their options with this package's internal checks, with the same kind of refusal: a
serial number over 20 bytes, for example, or a delta CRL whose base number isn't below its own.

A refusal never quotes the key or its passphrase. A refused value it does show is cut at 100 characters, with control
characters escaped.

## Parse results

A reader returns a `ParsedCertificate` or `ParsedCsr`. It starts with what signing takes, in the same shapes, with every
default filled in and `ordering: 'asGiven'`, then adds what the certificate or request also holds. Whatever a reader
can't type comes back raw, never dropped. A reader fails (`UNREADABLE_INPUT`) only on input OpenSSL 3.5 refuses:
whatever OpenSSL reads, a reader reads. `signOptionsFrom` turns a parsed certificate into the options that sign it
again, and refuses what can't be signed again rather than drop it.

```js
import { signOptionsFrom } from 'node-pki-schema';
import { certificate, parseCertificate } from 'node-pki-signer2';

const parsed = await parseCertificate(pem);
// csr: the request with the key to certify, ca: the CA's certificate and key
const signed = await certificate.sign({ ...signOptionsFrom(parsed), csr, ca });
```

The new certificate has the subject, validity and extensions of the one parsed, and a new random serial number. Add
`serialNumber: parsed.serialNumber` to keep that too. A negative or zero serial number can't be kept, since both
libraries refuse to sign one. An authorityKeyIdentifier with only a key identifier gets that of the CA that signs. One
that came back raw is copied as it is, such as one that also names the old CA and its serial number, so replace it when
another CA signs. With node-openssl-cert3 the parse result is `certificate` in what `openssl.certificate.parse(pem)`
gives.

A named extension comes as `{ oid, critical, der }` when its typed form can't hold what the certificate has, so never
look one up by its name alone. `findExtension` finds it either way:

```js
import { findExtension } from 'node-pki-schema';

const found = findExtension(parsed.extensions, 'keyUsage')?.extension;
if (found && 'usages' in found) console.log(found.usages); // a raw one has oid and der instead
```

Some extensions are typed though signing refuses them as options: a `pathLength` with `ca: false`, and a usage, policy or
TLS feature listed twice. `signOptionsFrom` and `csrOptionsFrom` give those as der, so use them rather than copy an
extension from a parse result into options ([ADR 0006](docs/adr/0006-more-parts-typed.md)).

`attributes.challengePasswordEncoding` is the string type a CSR's challenge password was sent in. `csrOptionsFrom` keeps
it, unless the password has characters that type doesn't allow. createCsr then chooses the type.

A CSR's challenge password is a secret, and so is `attributes.other`, which can hold one: never log a parse result
whole.

## Public names

`node-pki-schema` exports these. A test lists every one, and none is removed or renamed without a breaking release.

- **Option types** - `Subject`, `GeneralName`, `Extension` and every extension's parts, `KeyReference`, `KeyAlgorithm`,
  `SignatureOptions`, `CertificateContent`, `SignOptions`, `SelfSignOptions`, `CreateCsrOptions` and `CreateCrlOptions`
  with `CrlEntry` and `CrlExtension`
- **Parse-result types** - `ParsedCertificate`, `ParsedCsr` and their parts: `ParsedSubject`, `ParsedGeneralName`,
  `ParsedExtension`, `RawExtension`, `ParsedValidity`, `ParsedPublicKey`, `ParsedSignatureAlgorithm` and
  `ParsedCsrAttributes`
- **Errors** - `Refusal`, `ErrorCode` and `ERROR_CODES`, the codes the two libraries share (each can have more of its
  own), and `PARSE_STEPS`, the steps their readers fail in with `UNREADABLE_INPUT` when OpenSSL can't read the input
- **Checks** - `checkSubject`, `checkExtensions`, `checkExtension` (one part alone) and `checkValidity`, to try a
  setting before it is used, and `isAscii`
- **Keys** - `checkKeyReference` reads a PEM key only as OpenSSL writes it, refuses an encrypted key that would take too
  long to decrypt, and returns the bytes it checked (`der`) and PEM written from them (`block`, `pem`): read only those,
  never the caller's text. `openCheckedKey` opens a checked key with node:crypto, never OpenSSL, which would read
  whatever a traditionally encrypted key holds. It has one refusal for every way decrypting fails, and refuses a key it
  opens but can't write as PKCS#8. Only keys that sign are read (RSA with two primes up to 16,384 bits, EC on P-256,
  P-384 or P-521 with a private key from 1 to n - 1, Ed25519, Ed448, ML-DSA, SLH-DSA), from at most 64 KiB of PEM
  ([ADR 0004](docs/adr/0004-encrypted-key-cost-and-caller-values.md))
- **Signature choice** - `chooseSignature` checks the signature options against the signing key's public key and returns
  how to sign: PKCS #1 v1.5 or ECDSA with a hash (sha256 when none is asked for, whatever the curve), RSA-PSS with the
  hash, MGF1 and salt the CA/Browser Forum allows, or the key's own pure scheme (EdDSA, ML-DSA, SLH-DSA).
  `signatureAlgorithmIdentifier` gives the AlgorithmIdentifier of a signature algorithm
- **Round trip** - `signOptionsFrom` and `csrOptionsFrom` turn a parse result into content options. A value signing
  can't write as text becomes der (`stringValueDer`)
- **Lookups** - `findExtension`, `extensionName` and `extensionOid` find or name an extension, whether it is given by
  name or as `{ oid, critical, der }`, in options and in a parse result
- **Order** - `orderSubject` sorts a subject by `SUBJECT_TYPES` (the Baseline Requirements order), and `EXTENSION_ORDER`
  is the order of extensions, for `ordering: 'recommended'`. `'asGiven'` keeps the caller's order
- **Values** - What an option takes, for a form or a check of your own: `GENERAL_NAME_TYPES`, `KEY_USAGES`,
  `EXTENDED_KEY_USAGES`, `TLS_FEATURES`, `CRL_REASONS` (a distribution point's), `CURVES`, `HASHES`, `PADDINGS`, and
  `REVOCATION_REASONS` with their codes
- **Identifiers** - `SUBJECT_OIDS`, `EXTENSION_OIDS`, `EXTENDED_KEY_USAGE_OIDS`, `OTHER_NAME_OIDS`,
  `CSR_ATTRIBUTE_OIDS`, `PUBLIC_KEY_OIDS` and `CURVE_OIDS`

An attribute as `{ type, der }`, a general name as `{ type: 'raw', der }`, an otherName value as `{ der }` and a named
extension as `{ oid, critical, der }` are raw forms: they are issued byte for byte, so a parse result signs back. An
attribute's der is a value every OpenSSL 3.5 reads in a name, and any other is refused.

## Extensions of Microsoft, OCSP and Certificate Transparency

Besides RFC 5280's extensions, these have a name:

| Name                           | What it holds                                                                                                 |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| `microsoftTemplateInformation` | `template`, the certificate template's object identifier, with `majorVersion` and `minorVersion`              |
| `microsoftTemplateName`        | `templateName`, with `encoding` `'bmp'` (the default) or `'utf8'`                                             |
| `microsoftApplicationPolicies` | `policies`, in the shape of certificatePolicies                                                               |
| `microsoftSid`                 | `sid`, the account's security identifier as text, such as `S-1-5-21-1004336348-1177238915-682003330-1105`     |
| `ocspNoCheck`                  | Nothing. An OCSP responder's certificate has it                                                               |
| `signedCertificateTimestamps`  | `timestamps`, each with `logId`, `timestamp`, `algorithm`, `signature` and seldom `extensions`, hex for bytes |

```js
{ name: 'microsoftSid', sid: 'S-1-5-21-1004336348-1177238915-682003330-1105' }
```

## What grows in minor releases

New algorithms, extensions and error codes come in minor releases, so these unions get new members there, and the lists
and tables beside them (`HASHES`, `ERROR_CODES`, `EXTENSION_OIDS` and the like) new entries:

- `ErrorCode`
- `Hash`, `Padding` and `KeyAlgorithm`
- `PublicKeyAlgorithm`, `PureAlgorithm` and `SlhDsaAlgorithm`, and the schemes of `SignatureChoice` and
  `ParsedSignatureAlgorithm`
- `Extension`, `ParsedExtension` and `ExtensionName`, and `CrlExtension`
- `GeneralName`, `ParsedGeneralName` and `OtherNameValue`
- `SubjectType`, `ExtendedKeyUsage` and `TlsFeature`
- The string types an `encoding` names, such as that of `UserNotice`

A new member is not a breaking change here. Give a `switch` over one of them a `default` case, since one that relies on
covering every member stops compiling (`never`) or falls through when a member is added. What a parse result gives as
`other` or raw today can get a name the same way. An option type can also get a new optional field.

Removing a public name or a member, or refusing what was taken, is a breaking change. Before 1.0 that comes in a minor
release too, and the changelog marks it as breaking. The exceptions are refusing what OpenSSL refuses or writes
differently than asked, and closing a security problem: those are fixes and can come in any release.

## CRLs

`CreateCrlOptions` is the shape of a CRL: the CA, `thisUpdate` and `nextUpdate`, the CRL `number`, the revoked `entries`
and the CRL `extensions`. `checkCrl` (internal) checks all of it but the CA and the signature.
[ADR 0002](docs/adr/0002-crl-options.md) has the reasons.

- **Number** - Every CRL has a cRLNumber (RFC 5280 requires one), so `number` is required and every CRL is version 2
- **Entries** - `serialNumber`, `revocationDate`, and optionally `reason`, `invalidityDate` and `certificateIssuer`. A
  serial number is listed once per issuer. An empty list makes a CRL that revokes nothing
- **Reasons** - The ten CRLReason names of RFC 5280. `unspecified` is written as code 0, but RFC 5280 asks for no reason
  code instead, so leave `reason` out. `removeFromCRL` only goes in a delta CRL. In a CRL whose issuingDistributionPoint
  has `onlySomeReasons`, every entry has one of those reasons
- **Extensions** - `authorityKeyIdentifier`, `issuingDistributionPoint` for partitioned and indirect CRLs,
  `deltaCRLIndicator` for delta CRLs, `freshestCRL`, and any other as `{ oid, critical, der }`. Each named one has the
  criticality RFC 5280 gives it. They are issued in the order given, with the cRLNumber after them
- **Rules from RFC 5280** - nextUpdate after thisUpdate, at most one of the three `onlyContains...` flags, no empty
  issuingDistributionPoint, entries within its `onlySomeReasons`, a delta's base number below its own number, no
  freshestCRL in a delta CRL and only a fullName in its points, certificateIssuer only in an indirect CRL

## Internal names

`node-pki-schema/internal` exports what only node-openssl-cert3 and node-pki-signer2 need. **It has no stability
promise**: a name there can change or go in any release, so don't import it from anything else
([ADR 0005](docs/adr/0005-public-and-internal-names.md)). [docs/library-notes.md](docs/library-notes.md) describes it.

## Licence

[MIT](LICENSE). Changes are in [CHANGELOG.md](CHANGELOG.md), how to contribute in [CONTRIBUTING.md](CONTRIBUTING.md),
and how to report a vulnerability in [SECURITY.md](SECURITY.md).
