# ADR 0004: Reading a private key, the cost of an encrypted one, and caller values in refusals

Status: accepted, 2026-12-24

## Context

An encrypted PKCS#8 key sets its own decryption cost: its iteration count, its hash, the key length it asks PBKDF2 for,
or scrypt's N, r and p. node-pki-signer2 decrypts with node:crypto's `createPrivateKey`, which blocks the event loop
and can't be stopped. A key that asks for 2,147,483,647 iterations blocks it for minutes, whatever the passphrase.
cert3's openssl stops at its timeout, but only after that long. OpenSSL limits scrypt's memory to 32 MiB, not its time:
N = 2^17, r = 1 and p = 2^17 fits that memory and takes about half an hour.

The first version of this check read the cost from the caller's text, and the libraries then decrypted that text.
Reviews showed the two read PEM differently, so the cost checked was not the cost paid:

- OpenSSL takes a line with a colon as a header and skips it, and a base64 decoder skips the colon and decodes the
  rest, so a header line can hold a cheap key that the check reads in front of the costly one OpenSSL reads
- a NUL in a header line hides it from OpenSSL's header check, and `=` padding stops Node's decoder early
- OpenSSL drops every byte up to space at the end of a BEGIN or END line, control bytes included, and JavaScript's
  `trimEnd` doesn't, so a block can be hidden from the check
- OpenSSL reads lines in pieces of 254 bytes, so a BEGIN line further along a longer line starts a block for OpenSSL
- PBKDF2 repeats every iteration for each hash output of the key, so a keyLength of 67,108,864 would be 2^32 HMACs at
  2048 iterations. OpenSSL 3.5.5 refuses a keyLength that isn't the cipher's key size before deriving anything
  (EVP_R_UNSUPPORTED_KEYLENGTH, measured), so this didn't reproduce, but the check mirrors that refusal rather than rely
  on it
- a SHA-1 PRF takes two outputs for an AES-256 key, and SHA-512 and SHA-3 cost several times SHA-256 per iteration
- a traditionally encrypted RSA or EC key can have a costly EncryptedPrivateKeyInfo as its plaintext: the check can't
  see inside the ciphertext, openssl pkey decrypts the outer layer and then runs the inner KDF with no cap, and
  node:crypto refuses that shape in a millisecond

Reviews of node-pki-signer2's key.generate also found ways a caller's input got past the checks: the clone error kept as
a cause quotes the value it couldn't copy, `String()` throws on plain data such as `{ toString: null }` and its fallback
can throw too, `JSON.stringify` throws on a BigInt or a cycle, a refusal could quote a function's source or a symbol's
description, and an object made from AbortSignal's prototype, or a Proxy, passes `instanceof`.

## Decision

1. Decrypt exactly what was checked. `checkKeyReference` reads the key with `readKeyBlock` and returns its bytes
   (`der`) and PEM written here from them (`block` for an encrypted key, `pem` for one that isn't). A consumer
   reads only these, so how OpenSSL or node:crypto would read the caller's text no longer matters.
2. node:crypto decrypts every encrypted key, and OpenSSL never decrypts one the caller encrypted: a traditionally
   encrypted key's plaintext can't be checked, and OpenSSL reads whatever it holds. `openCheckedKey` gives `der`
   (PKCS#8) or `block` (traditional) to `createPrivateKey`, which refuses a nested EncryptedPrivateKeyInfo before
   deriving anything. Every key it opens, an unencrypted one too, is written as PKCS#8 and held to decision 9, as an
   unencrypted key is before it is read, and the KeyObject it returns is opened again from those checked bytes
   (decision 8), never the object it was given. Both libraries open keys with it, so there is one implementation and
   one refusal (decision 8). A consumer that needs OpenSSL gives it a key written from the KeyObject node:crypto made,
   as cert3 already does for unencrypted keys. An unencrypted key's `pem` may go to OpenSSL. A test records that the nested shape passes
   the check and that node:crypto refuses it.
3. The armour is read strictly, as OpenSSL writes it, and anything else is refused with the fix of re-exporting the
   key with `openssl pkcs8`. A label that doesn't look like one (a key on one line makes the whole key its label) is
   not quoted, so a refusal never shows key material:
   - at most 65,536 bytes of text (`MAX_KEY_PEM_BYTES`), refused before anything else is read. The largest key that
     can be used, an encrypted 16,384-bit RSA key as OpenSSL writes it, is about 13 KB, and an ML-DSA-87 key 7 KB.
     Every check takes time that grows with the text, and so does what node:crypto spends reading a key that passes.
     The cap is on the whole text, since a key reference holds the key alone: a file that also holds a certificate
     chain is cut down to the key before it is given
   - exactly one private key block, found as OpenSSL finds BEGIN lines (bytes up to space at the end dropped), and no
     BEGIN line inside a line longer than 254 bytes
   - the labels PRIVATE KEY, ENCRYPTED PRIVATE KEY, RSA PRIVATE KEY and EC PRIVATE KEY only
   - BEGIN and END lines exactly, with nothing after the dashes but a run of spaces, tabs and CRs
   - no header lines in a PKCS#8 key; an RSA or EC key may have exactly `Proc-Type: 4,ENCRYPTED` and `DEK-Info`,
     spaced as OpenSSL takes them, and the PEM written from it has those two only
   - base64 lines of at most 76 characters, no blank line, padding only at the end, and base64 that writes back the same
     bytes. The run of spaces, tabs and CRs at the end of a line is dropped first: a CRLF file has a CR, pasted keys
     often have the others, OpenSSL's decoder skips them, and only the decoded bytes go further. A loop drops it, since
     a regular expression ending in such a run takes quadratic time
   - the bytes one whole DER value (a traditionally encrypted key's are its ciphertext), shaped as its label says: a
     PrivateKeyInfo under PRIVATE KEY, an RSAPrivateKey or ECPrivateKey under the traditional labels. An
     EncryptedPrivateKeyInfo under an unencrypted label would skip the cost check, and a reader that goes by the DER
     and is given a passphrase would decrypt it uncapped
   - an unencrypted key held to decision 9 before anything reads it
4. An ENCRYPTED PRIVATE KEY's parameters are costed before the passphrase is checked, so before either library
   decrypts:
   - PBES2 with PBKDF2 and HMAC with SHA-1 (the default), SHA-224, SHA-256, SHA-384 or SHA-512; PBES2 with scrypt;
     and PKCS#12 with 3-key or 2-key triple DES. Every other scheme, KDF and PRF is refused, naming its identifier:
     the rest of PBES1 and PKCS#12 use RC2, RC4, DES or MD2, which OpenSSL 3 reads only with its legacy provider, and
     the PRFs MD5, SHA-512/224, SHA-512/256 and SHA-3 are ones OpenSSL doesn't write, SHA-3 five times slower
   - at most 2,000,000 iterations (`MAX_KEY_ITERATIONS`), above the 600,000 OWASP asks for
   - at most 4,000,000 units of work (`MAX_KEY_WORK`), counted in HMAC-SHA256 iterations: iterations × the hash's
     weight (1 for SHA-1, SHA-224 and SHA-256, 4 for SHA-384 and SHA-512, 3 for the PKCS#12 derivation). SHA-1 and
     SHA-224 take two hash outputs for a 32-byte key, twice the work of their iterations, but the iteration cap keeps
     that at 4,000,000, so the work cap decides only for the weighted hashes and no factor is kept that never decides
   - the PBES2 cipher one of the CBC ciphers `openssl pkcs8 -v2` writes and node:crypto opens: AES-128, AES-192 and
     AES-256, triple DES, Camellia, ARIA and SM4. Any other is refused, naming its OID, so a derivation never makes a
     key of a length the cap doesn't know (AES-256-XTS takes 64 bytes)
   - a PBKDF2 or scrypt keyLength only if it is the cipher's key size, mirroring OpenSSL's own refusal
   - scrypt N a power of two above 1, r and p at least 1 (OpenSSL refuses the rest too), and N × r × p at most
     262,144 (`MAX_SCRYPT_WORK`)
   - parameters the small DER reader can't read are refused: cut short, a negative INTEGER or one longer than 8
     bytes, or a SEQUENCE with more or fewer elements than it can have (PKCS#12 parameters exactly 2, scrypt 4 or 5,
     a PRF its OID and an optional NULL). The reader stops at the first element past the most a SEQUENCE can have, so
     it keeps a few elements whatever the input holds; a test runs it on 4,000,000 elements with a 64 MiB heap
5. A clone that fails is refused without a cause, in `snapshot` and in the parse-result copy. `snapshot` leaves out
   every property whose value is undefined, at every depth. The checks read such a property as one that wasn't given,
   but a library that asks with `in` (`'cps' in qualifier`) found it and threw a TypeError. An item of a list given as
   undefined stays, since leaving it out would move the items after it, and the checks refuse it. So a field an option
   doesn't have is refused only when it has a value: one given as undefined asks for nothing. That is `snapshot`'s
   doing, which the operations that sign or make a key, CSR or CRL start with. The checks alone still refuse such a
   field, and so do `signOptionsFrom` and `csrOptionsFrom`, which name the place of what is wrong in a parse result and
   so read it part by part instead of copying it whole first.
6. A caller's value shown in a refusal goes through `shown`, or `quoted` where a string is shown in quotes. Neither
   throws: when `String()` throws they fall back to the object's kind, and to a fixed text if that throws too. A
   function or a symbol is shown as `[function]` or `[symbol]`, never its source or description, in a list too.
   A boxed symbol is a symbol too. An unknown option's name is quoted. The text is cut at 100 characters
   (`MAX_SHOWN`) and control characters are escaped, so a refusal can't forge lines in a log. A test lists every
   `${...}` in a refusal's text outside `shown`, `quoted` and `count`, each checked not to be a caller's value as
   given, so a new raw one fails until it is wrapped or checked.
7. `checkSignal` takes only a real AbortSignal: it refuses a Proxy, and reads the `aborted` getter from AbortSignal's
   prototype, which throws for anything else. Everything is read inside one try, since a Proxy's traps run on
   `instanceof`.

8. `openCheckedKey` refuses every way decrypting fails with one text, whatever node:crypto's code:
   "<X>.pem couldn't be read with <X>.passphrase (CODE); check the passphrase, and give an RSA, EC, Ed25519, Ed448,
   ML-DSA or SLH-DSA key". A wrong passphrase leaves valid CBC padding about one time in 300 and then fails as a key node:crypto
   can't read (ERR_OSSL_UNSUPPORTED and others), so a text per code would tell those callers their key is the wrong
   type. The refusal names only the code, never node:crypto's message, and keeps no cause, since either could quote
   the key. `SUPPORTED_KEYS` is the closing fix, shared with decision 9's refusal. Anything but what
   `checkKeyReference` returned is refused, not left to throw a TypeError.
   It then writes every key, encrypted or not, as PKCS#8 DER, and holds what it wrote to decision 9. node:crypto
   opens some keys of an allowed type that it can't write again: an EC key whose public key is one zero byte or whose
   scalar is 64 bytes, an RSA-PSS key restricted to MD5, SHA-3 or SHAKE, to a salt length OpenSSL won't encode, or to
   trailer field 2. A consumer writes the key it opened, for OpenSSL or to sign, so such a key would fail there with
   node:crypto's raw error. It is refused here instead, with one text that names only the code, as above: "node:crypto
   opened <X>.pem but can't write its key (CODE), so it can't be used here; give an RSA, EC, Ed25519, Ed448, ML-DSA or
   SLH-DSA key as OpenSSL writes it". The key it gives back is opened again from the bytes it checked, so it is the
   key checked whatever object it was given. The write stays the consumer's to guard too: node:crypto runs under the
   host's OpenSSL configuration, which can refuse a write this one made.
   It reads what it is given as `snapshot` reads options: each field once, inside one try, and the bytes copied, so a
   getter that throws or changes its answer, a look-alike of a KeyObject (its type is read with KeyObject's own
   getter), or an encrypted key of a type `checkKeyReference` never gives is refused with the text above, never a
   TypeError. A code is shown only as node:crypto writes one (`/^[A-Z0-9_]{1,64}$/`), and any other, or one that
   can't be read, shows as `error`, so a thrown value can't forge a line. `checkKeyReference` refuses an unencrypted
   key node:crypto can't read the same way: "<X>.pem couldn't be read as a private key (CODE); give one private key
   in PEM form", with no message and no cause. `errorCode` is exported, so a consumer that refuses around its own
   node:crypto calls shows codes the same way.
9. A key must be one that signs here, and one whose reading no cap would otherwise leave unbounded (`checkKeyDer`):
   - a PrivateKeyInfo's algorithm is one of `SIGNING_KEY_OIDS`, the one list of keys that sign: `PUBLIC_KEY_OIDS`
     (RSA, RSA-PSS, EC, Ed25519, Ed448, ML-DSA-44, -65 and -87) and the twelve SLH-DSA parameter sets, SHA2 and SHAKE,
     128, 192 and 256, small and fast. Since ADR 0003 decision 23, `PUBLIC_KEY_OIDS` names SLH-DSA too, and
     `SIGNING_KEY_OIDS` is the same list. An SLH-DSA AlgorithmIdentifier with parameters is refused, as
     FIPS 205 gives it none; the twelve are found by identifier, never by a prefix of their names. Any other is refused, naming it and its OID where it has a name, and ending
     with `SUPPORTED_KEYS`. An allow list, since a deny list misses what it doesn't name: `createPrivateKey` takes
     0.4 s over a 10,000-bit DH key, and OpenSSL reads the old identifier 1.3.14.3.2.12 as DSA
   - the structure up to the algorithm is read as DER, a single-byte tag and a definite length in its shortest form,
     by the same small reader as the encryption parameters. A form another reader takes differently (a high-tag form
     of a tag, an indefinite or long-form length) is no PrivateKeyInfo, so the check never reads a different
     algorithm than OpenSSL does
   - an RSA key, alone or inside a PrivateKeyInfo (RSA and RSA-PSS), has version 0 and so two primes, and a modulus of
     at most 16,384 bits (`MAX_RSA_BITS`, the most generate makes). OpenSSL multiplies every prime of a multi-prime
     key as it reads it
   - an EC key is on P-256, P-384 or P-521 (`SIGNING_CURVE_OIDS`, the curves generate makes and `CURVE_OIDS` starts
     with), named rather than given as numbers. That is an allow list too: it refuses SM2, which node:crypto opens
     as a key of no type, and curves no signer here was built for. The ECPrivateKey inside a PrivateKeyInfo is read
     as well, since OpenSSL uses its parameters over the algorithm's: they must be absent or name the same curve.
     Parameters that are missing from the algorithm, or NULL (RFC 5480's implicitCurve) in either place, name no curve
     and are refused as PEM OpenSSL never writes, not as explicit numbers. So is an ECPrivateKey alone without them,
     since nothing else names its curve. Its [0] and [1] come at most once each and in that order, as OpenSSL reads
     them, so no second [0] names another curve. Its private key must be a key on the curve: an integer from 1 to
     n - 1, n the curve's order, in at most the curve's bytes (32, 48 or 66, RFC 5915) once leading zeros are
     dropped. node:crypto opens a key of 0, n or more, and writes it again, and a signer would fail on it or sign
     with a key that isn't one; one with more significant bytes than its curve has is one node:crypto can't write.
     Both are refused naming the curve, with the fix of a key generated on it. A key written shorter, without its
     leading zeros, or with zeros before it, as a writer that takes it for a signed INTEGER puts one, is read, plain
     as encrypted. The orders are tested against the curves themselves: (n - 1)G is -G
   - an RSA key may be smaller than the 2,048 bits generate makes. Refusing small keys when they are read would refuse
     keys users have already imported, so a minimum size is the consumer's decision, made where it signs

## Measurements

Measured with Node 24 and OpenSSL 3.5.5 on an Intel Xeon E-2324G at 3.1 GHz, with `pbkdf2Sync` (a hash output for one
iteration) and with `createPrivateKey` on keys written by `openssl pkcs8 -topk8`:

| Derivation                             | One iteration       | Key at the limit     | createPrivateKey           |
| -------------------------------------- | ------------------- | -------------------- | -------------------------- |
| HMAC-SHA256                            | 0.131 µs            | 2,000,000 iterations | 0.27 s (4,000,000: 0.55 s) |
| HMAC-SHA1, AES-256 key (two outputs)   | 0.132 µs per output | 2,000,000 iterations | 0.57 s                     |
| HMAC-SHA224, AES-256 key (two outputs) | 0.141 µs per output | 2,000,000 iterations | 0.56 s                     |
| HMAC-SHA384                            | 0.443 µs            | 1,000,000 iterations | 0.50 s                     |
| HMAC-SHA512                            | 0.448 µs            | 1,000,000 iterations | 0.45 s                     |
| PKCS#12 3DES                           |                     | 1,333,333 iterations | 0.26 s                     |
| scrypt N = 16384, r = 8, p = 2         |                     | N × r × p = 262,144  | 0.06 s                     |

SHA-3 PRFs measured 0.66 to 0.70 µs, five times SHA-256, which is one more reason they are refused. The slowest key
accepted takes about 0.6 s here, under a second. A slower machine took 2.3 s for SHA-512 at 2,000,000 iterations where
this one takes 0.9 s, so the slowest key accepted takes about 1.4 s there. The weights round the measured ratios up:
SHA-384 and SHA-512 measure 3.4 times SHA-256 and count 4, and the PKCS#12 derivation measures under 2 and counts 3, as
the three SHA-1 outputs it makes per iteration would.

## Consequences

- `SUPPORTED_KEYS` names SLH-DSA, so every refusal that ends with it changed, `openCheckedKey`'s decrypt text included.
  node-pki-signer2 and node-openssl-cert3 must give that text identically, so each takes it from here when it moves
  to `openCheckedKey`.
- An encrypted key is held to decision 9 only once node:crypto has opened it, since no reader here decrypts by hand.
  What reading it costs after decryption is bounded by `MAX_KEY_PEM_BYTES` and the KDF caps, and by OpenSSL's own limit
  of 10,000 bits on DH and DSA keys: the worst found is a 10,000-bit DH key behind 1 iteration, about 0.4 s on the
  machine above, then refused. That residue is the consumer's to rate-limit, for example per user.

- A key that both libraries used to read can now be refused: one with PEM not as OpenSSL writes it (header lines on a
  PKCS#8 key, spaces after the dashes, long lines, a DSA or other label), one encrypted with more work than above, or
  with a legacy scheme. OpenSSL's defaults (2048 iterations of HMAC-SHA256, scrypt N = 16384, r = 8, p = 1) and
  OWASP's 600,000 iterations pass. Each refusal says how to re-export or re-encrypt the key.
- An unencrypted key node:crypto can't read is refused with its code only, where the text used to carry Node's message
  and the error as its cause, which could quote the key. A PEM whose bytes aren't DER is refused before Node reads it.
- `firstKeyBlock`, `isEncrypted`, `privateKeyBlocks` and `checkKeyEncryption` are gone; `readKeyBlock` replaces them.
- The parameters are read with a small DER reader of their own, since the package has no dependencies.
- cert3 must stop giving openssl an encrypted key's `block`: it opens the key with node:crypto and gives openssl a key
  it wrote itself, as it does for unencrypted keys. That is cert3's own change.
- Each library had its own copy of the decryption and its text. Each switches to `openCheckedKey` once it takes a
  version with it, and deletes its copy.
- A PEM with spaces or tabs after the dashes or a base64 line, refused before, is now read.
- A key node:crypto opens but can't write is refused by `openCheckedKey`, unencrypted ones too, which it used to give
  back unchecked. An unencrypted key comes back as an equal KeyObject, no longer the same object.
- An encrypted key is checked as node:crypto wrote it, an unencrypted one as given too. They can differ for a key
  OpenSSL reads leniently: an encrypted PKCS#8 EC key whose algorithm names one curve and whose ECPrivateKey names
  P-256 is written on P-256 and opened, where the same key unencrypted is refused, and non-canonical DER inside an
  encrypted key is written canonically. What a consumer gets is always a key that passed the check; matching the
  unencrypted refusal would mean decrypting by hand, which nothing here does. A consumer still catches its own writes (decision 8), so a host configuration can't make them throw
  raw.
- A key both libraries used to read is now refused if it is a DH, DSA or other key that can't sign, a multi-prime or
  larger than 16,384-bit RSA key, or an EC key on a curve other than P-256, P-384 and P-521 or with explicit curve
  numbers, or if its PEM is over 64 KiB with the blocks around it.
- `PUBLIC_KEY_OIDS`, `MIN_RSA_BITS` and `MAX_RSA_BITS` are defined with the key reading (key-encryption.ts), which
  needs them, and re-exported where they were. `SIGNING_CURVE_OIDS` is new there, and `CURVE_OIDS` takes its three
  curves from it, so each curve's identifier is written once.
