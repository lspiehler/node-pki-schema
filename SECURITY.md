# Security policy

## Reporting a vulnerability

Report it privately through GitHub: on this repository's **Security** tab, choose **Report a vulnerability**
([direct link](https://github.com/lspiehler/node-pki-schema/security/advisories/new)). Please don't open a public issue
or pull request for it.

Say which version you use, what you pass in and what happens. Use a key and names made for the report, never real ones.

## What counts

This package checks options and private keys before node-openssl-cert3 or node-pki-signer2 sign with them. Examples of
what to report:

- an option that passes the checks and makes a certificate, CSR or CRL say something else than was asked for
- a private key whose reading or decrypting costs far more than the limits allow
- a refusal that shows a passphrase, key material or another secret, or that forges a line in a log
- a parse result that leaves out or changes something the certificate or CSR holds

If the problem is in how OpenSSL is run or how a signature is made, report it to the library that does it.

## Supported versions

Fixes go into the latest release.
