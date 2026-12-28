import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { checkExtension } from './extensions.ts';
import { timestampOctets, timestampText } from './timestamps.ts';

const GOOD = {
  logId: 'ab'.repeat(32),
  timestamp: '2026-12-17T18:00:00.123Z',
  algorithm: 'ecdsa',
  signature: '3003020101',
};
const check = (timestamps: unknown) => () =>
  checkExtension('sign certificate', 'extensions[0]', { name: 'signedCertificateTimestamps', timestamps });

function refuses(timestamps: unknown, message: string): void {
  assert.throws(
    check(timestamps),
    (error: unknown) =>
      error instanceof Refusal && error.message === `sign certificate: extensions[0].timestamps${message}`,
  );
}

describe('signedCertificateTimestamps', () => {
  test('takes one and several, with and without extensions', () => {
    assert.equal(check([GOOD])(), '1.3.6.1.4.1.11129.2.4.2');
    check([GOOD, { ...GOOD, algorithm: 'rsa', extensions: '0001' }, GOOD])();
  });

  test('refuses anything else', () => {
    for (const timestamps of [undefined, [], 'x']) {
      refuses(timestamps, ' must be a non-empty list of signed certificate timestamps');
    }
    refuses(
      [{ ...GOOD, version: 1 }],
      '[0] has no option "version"; the options are logId, timestamp, extensions, algorithm, signature',
    );
    for (const logId of [undefined, 'ab'.repeat(31), 'zz'.repeat(32), 5]) {
      refuses([{ ...GOOD, logId }], "[0].logId must be the log's identifier, 32 bytes in hex");
    }
    for (const timestamp of [
      '2026-12-17T18:00:00Z',
      '2026-02-30T18:00:00.000Z',
      '2026-12-17T24:00:00.000Z',
      '1969-12-31T23:59:59.999Z',
      0,
    ]) {
      refuses(
        [GOOD, { ...GOOD, timestamp }],
        '[1].timestamp must be a real UTC time from 1970 on, to the millisecond, such as 2026-12-17T18:00:00.000Z',
      );
    }
    for (const extensions of ['', 'a', null]) {
      refuses([{ ...GOOD, extensions }], '[0].extensions must be hex in whole bytes; leave it out when there are none');
    }
    for (const algorithm of [undefined, 'dsa', 'toString']) {
      refuses([{ ...GOOD, algorithm }], '[0].algorithm must be rsa or ecdsa');
    }
    refuses([{ ...GOOD, signature: '' }], '[0].signature must be hex in whole bytes');
  });

  test('takes at most the 65535 bytes the list holds, each timestamp with its length', () => {
    // 47 fixed octets and the 2 of its length
    check([{ ...GOOD, signature: 'ab'.repeat(65535 - 49) }])();
    refuses(
      [{ ...GOOD, signature: 'ab'.repeat(65535 - 48) }],
      ' takes over 65535 bytes, the most the list holds; list fewer timestamps',
    );
    const half = { ...GOOD, extensions: 'ab'.repeat(1000), signature: 'ab'.repeat(32767 - 1049) };
    check([half, half])();
    refuses(
      [half, { ...half, extensions: 'ab'.repeat(1002) }],
      ' takes over 65535 bytes, the most the list holds; list fewer timestamps',
    );
  });

  test('refuses a list with a missing item', () => {
    assert.throws(check(new Array(1)), Refusal);
    assert.throws(check([GOOD, ...new Array<undefined>(1)]), Refusal);
  });
});

test('a timestamp as text and as octets', () => {
  for (const [octets, text] of [
    ['0000000000000000', '1970-01-01T00:00:00.000Z'],
    ['0000013ddb27ded9', '2013-04-05T17:04:16.089Z'],
    ['0000e677d21fdbff', '9999-12-31T23:59:59.999Z'],
  ] as const) {
    assert.equal(timestampText(octets), text);
    assert.equal(timestampOctets(text), octets);
  }
  for (const octets of ['0000e677d21fdc00', 'ffffffffffffffff', '00', '', 'zz00000000000000']) {
    assert.throws(() => timestampText(octets), RangeError);
  }
});
