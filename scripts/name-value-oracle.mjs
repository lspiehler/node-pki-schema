// Writes fixtures/name-values.json: how openssl x509 reads each of a generated set of subject values, so a test can
// hold nameValueForm to OpenSSL row by row without running OpenSSL. Run it with the OpenSSL the readers follow
// (3.5), from the repository root: node scripts/name-value-oracle.mjs. Not run in CI. The file it writes is shipped,
// as node-pki-schema/fixtures/name-values.json, for the readers' tests.
// The values OpenSSL 3.5.9 began to read need both sides: an openssl of 3.5.0 to 3.5.8, and a Node built with 3.5.9 or
// later (Node 24.24 has 3.5.10). The script stops where the two don't differ on one.
import { X509Certificate } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const version = spawnSync('openssl', ['version'], { encoding: 'utf8' }).stdout.trim();

const hex = (text) => Buffer.from(text, 'hex');
const length = (n) =>
  n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
const tlv = (identifier, ...parts) => {
  const content = Buffer.concat(parts.map((part) => (typeof part === 'string' ? hex(part) : part)));
  return Buffer.concat([typeof identifier === 'number' ? Buffer.from([identifier]) : hex(identifier), length(content.length), content]);
};

// a fixed P-256 key and a signature openssl x509 doesn't check when it prints
const SPKI =
  '3059301306072a8648ce3d020106082a8648ce3d0301070342000495cb447d81da080e828a848d4ab9e01a40656d779347a3a69443d8cdd53cc812d407028569110cb9f086b38b85ca495d559f57008baecc7e8548d97abc2e0efd';
const ALGORITHM = '300a06082a8648ce3d040302';
const name = (value) => tlv(0x30, tlv(0x31, tlv(0x30, '0603550403', value)));
const issuer = name(tlv(0x0c, Buffer.from('issuer')));
const validity = tlv(0x30, tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const certificate = (value) => {
  const signed = tlv(0x30, 'a003020102', '020101', ALGORITHM, issuer, validity, name(value), SPKI);
  return tlv(0x30, signed, ALGORITHM, tlv(0x03, '00', '3006020101020101'));
};

const folder = mkdtempSync(join(tmpdir(), 'name-value-oracle-'));
const file = join(folder, 'c.der');
function read(value) {
  writeFileSync(file, certificate(value));
  const run = spawnSync('openssl', ['x509', '-inform', 'DER', '-in', file, '-noout', '-subject', '-nameopt', 'RFC2253,-esc_msb'], {
    encoding: 'utf8',
  });
  if (run.status !== 0) return { outcome: 'refused' };
  const printed = run.stdout.trim().replace(/^subject=CN=/, '');
  return { printed };
}

/** The decoded identifier: universal class, constructed or not, tag number (high form included) */
function decode(identifier) {
  const octets = hex(identifier);
  let tag = octets[0] & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    for (const octet of octets.subarray(1)) tag = tag * 128 + (octet & 0x7f);
  }
  return { universal: (octets[0] & 0xc0) === 0, constructed: (octets[0] & 0x20) !== 0, tag };
}
const STRINGS = new Set([12, 18, 19, 20, 22, 28, 30]);

const PRIMITIVE = [
  '', '41', '00', '07', '08', '0041', '0741', '0841', 'ff', '414243', '00e9', '0000', 'd800', 'd83dde00', 'fffe',
  '00000041', '0000d800', '00110000', '0010ffff', 'ffffffff', 'c080', 'c3', 'e08080', 'eda080', 'f4908080', 'f48fbfbf',
  'efbbbf41', 'c3a9', '2a03', '0c0141',
];
const nest = (depth) => {
  let inner = tlv(0x0c, '41');
  for (let i = 0; i < depth; i++) inner = tlv(0x2c, inner);
  return inner.toString('hex');
};
const PIECES = [
  '', '0c0141', '0c01410c0142', '0c01c30c01a9', '0c01c0', '0c0100', '040141', '04024142', '03020041', '0302084103',
  '0302074103', '1e020041', '1e02d800', '1e0141', '1e01411e0141', '1c0400000041', '1c0400110000', '130141', '070141',
  '0500', 'ff', '0c0141ff', '0000', '0c01410000', 'a0030c0141', '1f0c0141', '0c814141', '0c82000141', '2c030c0141',
  '2c800c01410000', '2c800c0141', '2c80000c0141', '30030c0141', '30800c01410000', nest(4), nest(5), nest(6), nest(7),
];
const FEW = ['41', '0041', '0c0141', ''];

const rows = [];
const add = (identifier, content, value = tlv(identifier, content)) => {
  const { universal, constructed, tag } = decode(identifier);
  const result = read(value);
  const outcome =
    result.outcome ?? (universal && !constructed && STRINGS.has(tag) ? 'text' : 'der');
  rows.push({ identifier, content, value: value.toString('hex'), outcome, ...(result.printed === undefined ? {} : { printed: result.printed }) });
};

for (let identifier = 0; identifier < 256; identifier++) {
  if ((identifier & 0x1f) === 0x1f) continue;
  const id = identifier.toString(16).padStart(2, '0');
  const contents = identifier >= 0x40 ? FEW : identifier & 0x20 ? PIECES : PRIMITIVE;
  for (const content of contents) add(id, content);
}
// the high-tag form of every universal tag number, primitive and constructed, and numbers from 31
for (let tag = 0; tag < 31; tag++) {
  const number = tag.toString(16).padStart(2, '0');
  for (const content of ['41', '0041', '00000041', '', 'c080']) add(`1f${number}`, content);
  for (const content of ['0c0141', '1e020041', '0c01c0', '']) add(`3f${number}`, content);
}
for (const [identifier, content] of [
  ['1f1f', '41'], ['1f20', '41'], ['1f7f', '41'], ['1f8100', '41'], ['3f1f', '0c0141'], ['1f800c', '41'],
  ['1f80800c', '41'], ['3f8010', '0c0141'], ['5f0c', '41'], ['9f0c', '41'], ['df0c', '41'], ['7f10', '0c0141'],
]) {
  add(identifier, content);
}
// lengths OpenSSL reads that DER doesn't write, and the indefinite form
add('0c', '41', hex('0c814141'));
add('0c', '41', hex('0c8200014141'.slice(0, 10)));
add('2c', '0c0141', hex('2c800c01410000'));
add('2c', '0c0141', hex('2c800c0141'));
add('30', '0c0141', hex('30800c01410000'));
add('30', '0c0141', hex('3080' + '0c0141'));
add('23', '03020041', hex('238003020041' + '0000'));
// an indefinite SEQUENCE is kept as sent, so OpenSSL only finds its end (asn1_find_end): indefinite elements nested
// to any depth, definite ones skipped unread, and one end-of-contents for each indefinite one
const indefinite = (depth, inner = '0500') => '3080'.repeat(depth) + inner + '0000'.repeat(depth);
for (const depth of [1, 2, 5, 6, 7, 8, 12, 31, 40, 120, 1000]) add('30', '', hex(indefinite(depth)));
for (const value of [
  indefinite(7, ''),
  indefinite(7, 'a080' + '0500' + '0000'),
  indefinite(7, '2c80' + '0c0141' + '0000'),
  indefinite(7, '1f8100' + '0141'),
  indefinite(7, '3003' + '0c0141'),
  indefinite(7, '0c80' + '41' + '0000'),
  indefinite(7, '0500').slice(0, -4),
  indefinite(7, '0500') + '0000',
  indefinite(7, '0500') + '0500',
  indefinite(7, '0001ff'),
  indefinite(7, '0c02' + '41'),
  '3080' + '3080' + '0500' + '0000' + '3080' + '0500' + '0000' + '0000',
  '3080' + '30800500' + '0000',
  // a tag-0 element that isn't end-of-contents, and definite elements skipped unread whatever they hold
  '3080' + '000100' + '0000',
  indefinite(7, '30020000'),
  indefinite(7, '04020000'),
  indefinite(7, '30023080'),
  indefinite(7, '3001ff'),
  indefinite(7, '3003ff0000'),
]) {
  add('30', '', hex(value));
}

// a zero length in the long form where a byte follows it, and in a SEQUENCE, which OpenSSL never looks into: every
// 3.5 reads these. At the end of its container only 3.5.9 and later do, in a string of any type, at any depth
for (const [identifier, content] of [['2c', '0c81000c00'], ['2c', '2c800c81000000'], ['30', '0c8100']]) {
  add(identifier, content);
}
add('2c', '0c8100', hex('2c800c81000000'));
const cutRows = [];
const addCut = (identifier, content, value = tlv(identifier, content)) => {
  const { constructed, tag } = decode(identifier);
  new X509Certificate(certificate(value)); // throws where Node's OpenSSL refuses it
  if (read(value).outcome !== 'refused') throw new Error(`${version} reads ${value.toString('hex')}`);
  const outcome = !constructed && STRINGS.has(tag) ? 'text' : 'der';
  cutRows.push({ identifier, content, value: value.toString('hex'), outcome });
};
for (const identifier of ['27', '28', '29', '2b', '2c', '2d', '2e', '2f', '32', '33', '34', '36', '3c', '3d', '3e']) {
  for (const content of ['0c8100', '04820000']) addCut(identifier, content);
}
for (const content of ['0c00' + '0c8100', '0c0141' + '0c8100', '2c8100', '1f0c8100', '2c030c8100', '2c092c072c052c030c8100']) {
  addCut('2c', content);
}
addCut('23', '03020041' + '038100');
addCut('0c', '', hex('0c8100'));
addCut('2c', '', hex('2c8100'));

rmSync(folder, { recursive: true });
const cutZeroLengths = { refusedBy: version, readBy: `OpenSSL ${process.versions.openssl} (Node ${process.version})`, rows: cutRows };
const counts = rows.reduce((all, { outcome }) => ({ ...all, [outcome]: (all[outcome] ?? 0) + 1 }), {});
writeFileSync(
  new URL('../fixtures/name-values.json', import.meta.url),
  `${JSON.stringify({ openssl: version, counts, rows, cutZeroLengths }, null, 0).replace(/\},\{/g, '},\n{')}\n`,
);
console.log(version, rows.length, 'rows', counts, cutRows.length, 'read by', cutZeroLengths.readBy);
