# ADR 0005: Public names and internal names

Status: accepted, 2026-12-26

## Context

The package had one entry point with 221 names. Most of them are the helpers, tables and limits node-openssl-cert3 and
node-pki-signer2 build on, and few mean anything to someone who only signs or reads certificates. Once the package is on
npm every exported name is public API, so renaming a helper would be a breaking change for everyone, and the two
libraries could no longer change what only they use.

## Decision

1. The package has two entry points. `node-pki-schema` holds the public names, and `node-pki-schema/internal` the ones
   only node-openssl-cert3 and node-pki-signer2 need. No name is in both.
2. A name is public when one of these holds, checked against real use in both libraries and in an application built on
   them:
   - it is the type of an option or a result, or a part of one
   - it is `Refusal` or an error code, or `PARSE_STEPS`, which callers branch on
   - an application uses it: the checks that try a setting before it is saved (`checkSubject`, `checkExtensions`,
     `checkExtension`, `checkValidity`), `checkKeyReference` with `openCheckedKey`, the tables that name things and
     the functions that turn a parse result back into options
   - reading a parse result needs it: `findExtension`, `extensionName` and `extensionOid`, since a named extension can
     come as `{ oid, critical, der }`
   - it lists the values of a public type that an application offers or checks: `GENERAL_NAME_TYPES`, `KEY_USAGES`,
     `EXTENDED_KEY_USAGES`, `TLS_FEATURES`, `CRL_REASONS`, `REVOCATION_REASONS`, `CURVES`, `HASHES` and `PADDINGS`
   - one of the libraries exports it again, so it is part of that library's own public API
3. Everything else is internal. When in doubt a name is internal: moving one to the public names later breaks nobody,
   and taking one back does. So the lists of what goes inside a general name, a constraint or an access description
   (`OTHER_NAME_KINDS`, `NAME_CONSTRAINT_TYPES`, `ACCESS_METHODS`) and `ML_DSA` wait until an application needs them.
4. `node-pki-schema/internal` has no stability promise. A name there can change or go in any release, patch releases
   included, so nothing but the two libraries should import it, and each of them pins an exact version of this package.
5. `src/index.test.ts` lists the public names, types included, and fails when the entry point has one more or one less.
   A change to that list is deliberate and goes in the changelog. The internal names have no such list.
6. The name value oracle (`node-pki-schema/fixtures/name-values.json` and its types) is for the libraries' tests. It is
   internal too, whatever its path.

## Consequences

- Both libraries import the names that moved from `node-pki-schema/internal` when they take this version. Nothing else
  about those names changes.
- Both entry points share their modules, so there is one `Refusal` class and `instanceof` holds whichever entry point a
  check came from.
- A new export goes to `src/internal.ts` unless decision 2 makes it public. A test fails when a module exports a value
  neither entry point has.
- A public name's declaration can only use public types, or a consumer couldn't name what it is given.
  `src/public-types.test.ts` walks the declarations and fails on any other.
