// Test helper, not published (tsconfig.build.json leaves out src/test-*.ts): just enough DER to build encrypted keys
// with any parameters, for the tests of key-encryption.ts and texts.test.ts.
import { createCipheriv, generateKeyPairSync, pbkdf2Sync, randomBytes, scryptSync } from 'node:crypto';

function length(size: number): Buffer {
  if (size < 0x80) return Buffer.from([size]);
  const hex = size.toString(16);
  const bytes = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  return Buffer.concat([Buffer.from([0x80 | bytes.length]), bytes]);
}

export function tlv(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
}

export const seq = (...content: Buffer[]): Buffer => tlv(0x30, ...content);
export const octets = (bytes: Buffer): Buffer => tlv(0x04, bytes);
export const NULL = Buffer.from([0x05, 0x00]);

export function integer(value: bigint): Buffer {
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  if (parseInt(hex.slice(0, 2), 16) & 0x80) hex = `00${hex}`;
  return tlv(0x02, Buffer.from(hex, 'hex'));
}

export function oid(dotted: string): Buffer {
  const [first = 0, second = 0, ...rest] = dotted.split('.').map(Number);
  const bytes = [first * 40 + second];
  for (const arc of rest) {
    const groups = [arc & 0x7f];
    for (let value = Math.floor(arc / 128); value > 0; value = Math.floor(value / 128)) {
      groups.unshift((value & 0x7f) | 0x80);
    }
    bytes.push(...groups);
  }
  return tlv(0x06, Buffer.from(bytes));
}

/** DER as a PEM block with this label, in 64-character lines as OpenSSL writes it */
export function pem(der: Buffer, label = 'ENCRYPTED PRIVATE KEY'): string {
  const base64 = (der.toString('base64').match(/.{1,64}/g) ?? []).join('\n');
  return `-----BEGIN ${label}-----\n${base64}\n-----END ${label}-----\n`;
}

/** The elements of a DER SEQUENCE (or other constructed element), each as its whole TLV */
export function elements(der: Buffer): Buffer[] {
  const read = (at: number): { start: number; end: number } => {
    const first = der[at + 1] ?? 0;
    const bytes = first & 0x80 ? first & 0x7f : 0;
    const length = bytes === 0 ? first : der.subarray(at + 2, at + 2 + bytes).readUIntBE(0, bytes);
    return { start: at + 2 + bytes, end: at + 2 + bytes + length };
  };
  const outer = read(0);
  const items: Buffer[] = [];
  for (let at = outer.start; at < outer.end; at = read(at).end) items.push(der.subarray(at, read(at).end));
  return items;
}

/** The bytes of a PEM block of one key */
export function derOf(block: string): Buffer {
  return Buffer.from(block.split('\n').slice(1, -2).join(''), 'base64');
}

export const PASSPHRASE = 'x';
export const PBES2 = '1.2.840.113549.1.5.13';
export const PBKDF2 = '1.2.840.113549.1.5.12';
export const SCRYPT = '1.3.6.1.4.1.11591.4.11';
export const AES128_CBC = '2.16.840.1.101.3.4.1.2';
export const AES256_CBC = '2.16.840.1.101.3.4.1.42';
export const HMAC = {
  sha1: '1.2.840.113549.2.7',
  sha224: '1.2.840.113549.2.8',
  sha256: '1.2.840.113549.2.9',
  sha384: '1.2.840.113549.2.10',
  sha512: '1.2.840.113549.2.11',
} as const;
export const PKCS12_3DES = '1.2.840.113549.1.12.1.3';

const inner = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' });

export interface Pbkdf2Options {
  /** default sha256; null leaves the PRF out, which means HMAC-SHA1 */
  prf?: keyof typeof HMAC | null;
  keyLength?: bigint;
  cipher?: string;
  /** encrypt the key for real, so node:crypto opens it with PASSPHRASE (AES-256-CBC only) */
  real?: boolean;
  /** what is encrypted when `real`: an Ed25519 PrivateKeyInfo unless other bytes are given */
  plaintext?: Buffer;
}

/** An Ed25519 key encrypted with PBES2 and PBKDF2, AES-256-CBC unless another cipher is given */
export function pbkdf2Key(iterations: bigint, options: Pbkdf2Options = {}): string {
  const { prf = 'sha256', keyLength, cipher = AES256_CBC, real = false, plaintext = inner } = options;
  const salt = randomBytes(16);
  const iv = randomBytes(16);
  let data = randomBytes(64);
  if (real) {
    const secret = pbkdf2Sync(PASSPHRASE, salt, Number(iterations), 32, prf ?? 'sha1');
    const encrypt = createCipheriv('aes-256-cbc', secret, iv);
    data = Buffer.concat([encrypt.update(plaintext), encrypt.final()]);
  }
  const params = [octets(salt), integer(iterations)];
  if (keyLength !== undefined) params.push(integer(keyLength));
  if (prf !== null) params.push(seq(oid(HMAC[prf]), NULL));
  const kdf = seq(oid(PBKDF2), seq(...params));
  return pem(seq(seq(oid(PBES2), seq(kdf, seq(oid(cipher), octets(iv)))), octets(data)));
}

/** An Ed25519 key encrypted with PBES2, scrypt and AES-256-CBC */
export function scryptKey(n: bigint, r: bigint, p: bigint, real = false): string {
  const salt = randomBytes(16);
  const iv = randomBytes(16);
  let data = randomBytes(64);
  if (real) {
    const secret = scryptSync(PASSPHRASE, salt, 32, { N: Number(n), r: Number(r), p: Number(p) });
    const encrypt = createCipheriv('aes-256-cbc', secret, iv);
    data = Buffer.concat([encrypt.update(inner), encrypt.final()]);
  }
  const kdf = seq(oid(SCRYPT), seq(octets(salt), integer(n), integer(r), integer(p)));
  return pem(seq(seq(oid(PBES2), seq(kdf, seq(oid(AES256_CBC), octets(iv)))), octets(data)));
}

/** A key with a PBES1 or PKCS#12 scheme, whose parameters are SEQUENCE { salt, iterations } */
export function saltIterationsKey(scheme: string, iterations: bigint): string {
  return pem(seq(seq(oid(scheme), seq(octets(randomBytes(8)), integer(iterations))), octets(randomBytes(64))));
}
