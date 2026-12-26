# CLAUDE.md

The X.509 option types, checks and refusal texts, extension order, limits and error codes shared by
node-openssl-cert3 (`lspiehler/node-openssl-cert3`) and node-pki-signer2 (`lspiehler/node-pki-signer2`). Both
libraries must accept and refuse exactly the same options with the same message, and read a certificate or CSR into
the same result, so every shared rule and the parse-result shapes live here once. The readers themselves live in the
libraries (ADR 0003). Decisions and their reasons are in `docs/adr/`; read them before changing the design. What each
library does on its own is in `docs/library-notes.md`.

## Changes
- Make every change on a branch and open a pull request against `master`. Don't push to `master`.
- If you notice anything urgent while working (security, crashes, data loss), report it, even if it's outside the task.
- Each library pins one exact version of this package. Prepare version bumps with their CHANGELOG.md entry and check the
  tarball (`npm run build`, then `node scripts/check-pack.mjs`). The maintainer publishes.
- A change to a check or a refusal text changes both libraries: bump the pinned version in each, and run their tests.

## Code
- TypeScript, erasable syntax only (tests run with Node's type stripping). The package is published as compiled ES
  modules plus types (`npm run build` → `dist/`, also on install from git through `prepare`).
- No runtime dependencies; Node built-ins only. Nothing here runs OpenSSL, signs or does I/O.
- A new export goes to `src/internal.ts`. It goes to `src/index.ts`, and the list in `src/index.test.ts`, only when a
  consumer of the libraries needs it (ADR 0005): a public name can't be taken back without a breaking release.
- A check takes the step first, then the option's path where it isn't fixed, then the value. It refuses with `Refusal`
  (code `INVALID_OPTION`), and never mutates its input. Messages say what is wrong, name the option's path and end with the fix.
- A rule that exists only because of one library's implementation (an OpenSSL quirk) stays in that library.
- A parse result is a superset of what signing takes: a field added to a signing shape gets its parsed form, and
  whatever parse returns raw, signing takes back (ADR 0003).
- Never look an extension up by name alone: a named extension can come as `{ oid, critical, der }`, so use
  `findExtension` / `extensionName` (ADR 0003 decision 19). Text both readers make from bytes comes from one formatter
  here (decision 18).

## Tests
- `node:test`. Before committing, run `npm run typecheck`, `npm run lint`, `npm run format:check` and `npm test`.
- A pull request from a fork must never run on a self-hosted runner: in a public repository CI uses GitHub-hosted ones.

## Dependencies
- Exact versions published at least 14 days earlier (`npm install --before=<date>`). TypeScript stays on 5.9.x, as in
  the libraries.
