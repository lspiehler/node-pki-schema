# Contributing

Bug reports and pull requests are welcome. Report a vulnerability privately instead, as [SECURITY.md](SECURITY.md) says.

## Before you start

Every check and refusal text here is shared by node-openssl-cert3 and node-pki-signer2, so a change to one changes both
libraries. For anything larger than a fix, open an issue first. The reasons behind the design are in
[docs/adr/](docs/adr/), and what each library does on its own is in [docs/library-notes.md](docs/library-notes.md).

## Set up

Node.js 24.11 or later. The tests need no OpenSSL.

```sh
npm ci
npm run typecheck
npm run lint
npm run format:check
npm test
npm run build && node scripts/check-pack.mjs
```

`npm run format` formats the source.

## What a change needs

- **One purpose** - Leave unrelated refactoring to a pull request of its own
- **Tests** - `node:test`, beside the source file. The golden tests pin every refusal text and table, so a change to one
  shows up there and has to be deliberate
- **No runtime dependencies** - Node built-ins only. TypeScript in erasable syntax, since the tests run on Node's type
  stripping
- **Refusals that help** - A message says what is wrong, names the option's path and ends with the fix. Show a caller's
  value only through `shown` or `quoted`, so no secret or line break gets into a log
- **Internal by default** - A new export goes to `src/internal.ts`. Public names are a promise
  ([ADR 0005](docs/adr/0005-public-and-internal-names.md))
- **A changelog entry** - Under the version not released yet in [CHANGELOG.md](CHANGELOG.md), for anything a user of the
  package notices

Contributions are under the [MIT licence](LICENSE), like the rest of the package.
