import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import {
  MAX_SKIP_CERTS,
  NAME_CONSTRAINT_TYPES,
  checkIpRange,
  checkNameConstraints,
  checkSkipCerts,
  formatBits,
  ipOctets,
  ipRangeText,
  ipText,
} from './constraints.ts';
import { checkGeneralName } from './names.ts';

const STEP = 'sign certificate';

function refusal(run: () => unknown): Refusal {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Refusal, `expected a refusal, got ${String(caught)}`);
  assert.equal(caught.code, 'INVALID_OPTION');
  assert.equal(caught.step, STEP);
  return caught;
}

function refuses(run: () => unknown, message: RegExp): void {
  assert.match(refusal(run).message, message);
}

/** Checks nameConstraints as the extension at extensions[1] */
function constraints(fields: Record<string, unknown>): void {
  checkNameConstraints(STEP, 'extensions[1]', fields);
}

function accepts(constraint: unknown, list = 'permitted'): void {
  constraints({ [list]: [constraint] });
}

function refusesConstraint(constraint: unknown, message: RegExp, list = 'permitted'): void {
  refuses(() => {
    accepts(constraint, list);
  }, message);
}

const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

describe('checkNameConstraints', () => {
  test('takes every type, permitted and excluded, alone or together', () => {
    const permitted = [
      { type: 'dns', value: 'example.com' },
      { type: 'ip', value: '10.0.0.0/8' },
      { type: 'ip', value: '2001:db8::/32' },
      { type: 'email', value: '.example.com' },
      { type: 'email', value: 'example.com' },
      { type: 'email', value: 'boss@example.com' },
      { type: 'uri', value: 'example.org' },
      { type: 'uri', value: '.example.org' },
      { type: 'dirName', value: [[{ type: 'organizationName', value: 'Example' }]] },
    ];
    const excluded = [
      { type: 'dns', value: 'bad.example.com' },
      { type: 'ip', value: '0.0.0.0/0' },
      { type: 'ip', value: '::/0' },
    ];
    constraints({ permitted, excluded });
    constraints({ permitted });
    constraints({ excluded });
    constraints({ excluded: [{ type: 'dirName', value: [[{ type: 'countryName', value: 'US' }]] }] });
  });

  test('refuses constraints that are missing or empty', () => {
    refuses(() => {
      constraints({});
    }, /^sign certificate: extensions\[1\] needs permitted, excluded or both$/);
    for (const list of ['permitted', 'excluded']) {
      for (const value of [[], 'example.com', {}, null]) {
        refuses(
          () => {
            constraints({ [list]: value });
          },
          new RegExp(
            `extensions\\[1\\]\\.${list} must be a non-empty list, such as \\[\\{ type: 'dns', value: 'example\\.com' \\}\\]; leave it out for none`,
          ),
        );
      }
    }
  });

  test('refuses an empty DNS name: excluded, as not supported yet; permitted, as not a name', () => {
    refusesConstraint(
      { type: 'dns', value: '' },
      /extensions\[1\]\.excluded\[0\]\.value is empty; a constraint on no DNS names at all isn't supported yet/,
      'excluded',
    );
    refusesConstraint({ type: 'dns', value: '' }, /permitted\[0\]\.value must be a host name of whole labels/);
  });

  test('refuses a DNS name with a leading dot, naming the fix', () => {
    refusesConstraint(
      { type: 'dns', value: '.example.com' },
      /permitted\[0\]\.value "\.example\.com" starts with a dot, which isn't DNS constraint syntax \(RFC 5280 4\.2\.1\.10\); write "example\.com", which covers that name and every name under it/,
    );
    refusesConstraint({ type: 'dns', value: '.' }, /must be a host name of whole labels/);
  });

  test('refuses host names that are not whole ASCII labels', () => {
    const tooLong = `${'a'.repeat(63)}.`.repeat(4) + 'com';
    for (const value of [
      '*.example.com',
      'example.com.',
      'exa mple.com',
      '-a.example.com',
      'a-.example.com',
      'bücher.example',
      'a..b',
      'a'.repeat(64),
      tooLong,
      5,
      undefined,
    ]) {
      refusesConstraint(
        { type: 'dns', value },
        /value must be a host name of whole labels \(letters, digits and hyphens\), such as example\.com; write an internationalized domain name in its xn-- \(punycode\) form/,
      );
    }
    accepts({ type: 'dns', value: 'xn--bcher-kva.example' });
    accepts({ type: 'dns', value: `${'a'.repeat(63)}.com` });
  });

  test('refuses email constraints that are not a mailbox, host or domain', () => {
    for (const value of ['@example.com', 'a b@example.com', 'user@', 'user@.example.com', '', 'a@b@example.com', 5]) {
      refusesConstraint({ type: 'email', value }, /must be a (mailbox|host name)/);
    }
  });

  test("refuses a mailbox local part Go can't parse, and takes dot-atom ones", () => {
    for (const local of ['a"b', 'a;b', 'a,b', 'a(b', 'a..b', '.a', 'a.', 'copy:a', 'a\\b', 'a b', 'é']) {
      refusesConstraint(
        { type: 'email', value: `${local}@example.com` },
        /must be a mailbox \(user@example\.com\), a host \(example\.com\) or a domain \(\.example\.com\); a mailbox's local part is letters, digits and .* with single dots between them, as Go reads it/,
      );
    }
    for (const value of ["o'brien+tag@example.com", 'a.b.c@example.com', 'x#y$z@example.com', '{a}|~@example.com']) {
      accepts({ type: 'email', value });
    }
  });

  test('refuses an IP address as a host, naming the ip constraint to use', () => {
    for (const [type, value, range] of [
      ['dns', '10.0.0.1', '10.0.0.1/32'],
      ['uri', '10.0.0.1', '10.0.0.1/32'],
      ['email', 'a@10.0.0.1', '10.0.0.1/32'],
      ['email', '.10.0.0.1', '10.0.0.1/32'],
      ['dns', '.10.0.0.1', '10.0.0.1/32'],
      ['uri', '.10.0.0.1', '10.0.0.1/32'],
      ['dns', '2001:db8::1', '2001:db8::1/128'],
    ] as const) {
      refusesConstraint(
        { type, value },
        new RegExp(
          `is an IP address, which a host constraint never matches; constrain it as \\{ type: 'ip', value: '${escape(range)}' \\}`,
        ),
      );
    }
  });

  test('refuses a URI constraint with a scheme, port or path', () => {
    for (const value of ['https://example.com', 'example.com:443', 'example.com/path', '.', '']) {
      refusesConstraint(
        { type: 'uri', value },
        /must be a host name of whole labels .*, a host such as example\.com or \.example\.com, without a scheme, port or path/,
      );
    }
  });

  test('refuses IPv4 ranges written as IPv6, in every form, naming the IPv4 range', () => {
    for (const [value, range] of [
      ['::ffff:10.0.0.0/104', '10.0.0.0/8'],
      ['::ffff:a00:0/104', '10.0.0.0/8'],
      ['::10.0.0.0/104', '10.0.0.0/8'],
      ['::ffff:0:10.0.0.0/104', '10.0.0.0/8'],
      ['::ffff:0:0/96', '0.0.0.0/0'],
      ['::ffff:192.0.2.1/128', '192.0.2.1/32'],
    ] as const) {
      for (const list of ['permitted', 'excluded']) {
        refusesConstraint(
          { type: 'ip', value },
          new RegExp(
            `${list}\\[0\\]\\.value ${escape(value)} is an IPv4 range written as IPv6, which never matches an IPv4 address; write ${escape(range)}$`,
          ),
          list,
        );
      }
    }
    // an IPv6 range that only looks like one is taken
    accepts({ type: 'ip', value: '64:ff9b::/96' });
  });

  test('refuses an IP range that is not CIDR, or has bits beyond its prefix', () => {
    for (const value of [
      '10.0.0.0',
      '10.0.0.0/33',
      '2001:db8::/129',
      '10.0.0.0/08',
      '10.0.0.0/-1',
      '10.0.0.0/8/8',
      '10.0.0.0/',
      'fe80::%eth0/64',
      'x/8',
      '010.0.0.0/8',
      '',
      5,
    ]) {
      refusesConstraint(
        { type: 'ip', value },
        /must be an IP range in CIDR form, such as 10\.0\.0\.0\/8 or 2001:db8::\/32/,
      );
    }
    refusesConstraint(
      { type: 'ip', value: '10.1.0.0/8' },
      /10\.1\.0\.0\/8 has bits set beyond its \/8 prefix; write the range's first address, 10\.0\.0\.0\/8/,
    );
    refusesConstraint(
      { type: 'ip', value: '2001:db8::1/32' },
      /2001:db8::1\/32 has bits set beyond its \/32 prefix; write the range's first address, 2001:db8:0:0:0:0:0:0\/32/,
    );
  });

  test('directory names follow the subject rules, with at least one RDN', () => {
    refusesConstraint({ type: 'dirName', value: [] }, /permitted\[0\]\.value must hold at least one RDN/);
    refusesConstraint({ type: 'dirName', value: 'CN=x' }, /permitted\[0\]\.value must be a list of RDNs/);
    refusesConstraint(
      { type: 'dirName', value: [[{ type: 'countryName', value: 'USA' }]] },
      /permitted\[0\]\.value\[0\]\[0\]\.value/,
    );
  });

  test('refuses otherName and registeredId, and types it does not know', () => {
    for (const type of ['otherName', 'registeredId']) {
      refusesConstraint(
        { type, value: '1.2.3' },
        new RegExp(
          `permitted\\[0\\]\\.type ${type} can't be constrained: OpenSSL and Go reject the certificates under a CA with such a constraint; use dns, email, uri, ip, dirName$`,
        ),
      );
    }
    for (const type of ['DNS', 'x400Address', undefined]) {
      refusesConstraint(
        { type, value: 'x' },
        /permitted\[0\]\.type .* isn't a constraint type; use dns, email, uri, ip, dirName/,
      );
    }
    assert.deepEqual(NAME_CONSTRAINT_TYPES, ['dns', 'email', 'uri', 'ip', 'dirName']);
  });

  test('refuses a field a constraint does not take, and a constraint that is not an object', () => {
    refusesConstraint({ type: 'dns', value: 'example.com', minimum: 0 }, /permitted\[0\] has no option "minimum"/);
    refusesConstraint('example.com', /permitted\[0\] must be a plain object/);
  });
});

describe('checkIpRange', () => {
  const range = (value: string) => checkIpRange(STEP, 'value', value);

  test('returns the address, family, prefix and the address and mask as numbers', () => {
    assert.deepEqual(range('10.0.0.0/8'), {
      address: '10.0.0.0',
      family: 4,
      prefix: 8,
      addressBits: 0x0a000000n,
      maskBits: 0xff000000n,
    });
    assert.deepEqual(range('192.0.2.1/32'), {
      address: '192.0.2.1',
      family: 4,
      prefix: 32,
      addressBits: 0xc0000201n,
      maskBits: 0xffffffffn,
    });
    assert.deepEqual(range('0.0.0.0/0'), { address: '0.0.0.0', family: 4, prefix: 0, addressBits: 0n, maskBits: 0n });
    assert.deepEqual(range('2001:db8::/32'), {
      address: '2001:db8::',
      family: 6,
      prefix: 32,
      addressBits: 0x20010db8n << 96n,
      maskBits: 0xffffffffn << 96n,
    });
    assert.deepEqual(range('::/0'), { address: '::', family: 6, prefix: 0, addressBits: 0n, maskBits: 0n });
    const all = (1n << 128n) - 1n;
    assert.deepEqual(range('2001:db8::1/128'), {
      address: '2001:db8::1',
      family: 6,
      prefix: 128,
      addressBits: (0x20010db8n << 96n) | 1n,
      maskBits: all,
    });
  });

  test('reads every way of writing an IPv6 address', () => {
    const bits = 0xfe80n << 112n;
    for (const value of [
      'fe80::/10',
      'FE80::/10',
      'fe80:0:0:0:0:0:0:0/10',
      'fe80:0000:0000:0000:0000:0000:0000:0000/10',
    ]) {
      assert.equal(range(value).addressBits, bits, value);
      assert.equal(range(value).maskBits, 0xffc0n << 112n, value);
    }
    assert.equal(range('::1/128').addressBits, 1n);
    assert.equal(range('1::/16').addressBits, 1n << 112n);
    // the NAT64 prefix without a dotted tail is just IPv6 bits, even at /96
    assert.equal(range('64:ff9b::/96').addressBits, 0x64ff9bn << 96n);
  });

  test('refuses with the path it is given', () => {
    refuses(
      () => checkIpRange(STEP, 'names[0].value', '10.0.0.1/8'),
      /^sign certificate: names\[0\]\.value 10\.0\.0\.1\/8 has bits/,
    );
  });
});

describe('formatBits', () => {
  test('writes IPv4 dotted and IPv6 as eight full groups', () => {
    assert.equal(formatBits(0x0a000000n, 4), '10.0.0.0');
    assert.equal(formatBits(0xffffffffn, 4), '255.255.255.255');
    assert.equal(formatBits(0n, 4), '0.0.0.0');
    assert.equal(formatBits(0x20010db8n << 96n, 6), '2001:db8:0:0:0:0:0:0');
    assert.equal(formatBits(0n, 6), '0:0:0:0:0:0:0:0');
    assert.equal(formatBits((1n << 128n) - 1n, 6), 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');
  });

  test('round-trips what checkIpRange reads', () => {
    for (const [value, written] of [
      ['10.20.30.0/24', '10.20.30.0'],
      ['2001:db8:1:2::/64', '2001:db8:1:2:0:0:0:0'],
    ] as const) {
      const { addressBits, family } = checkIpRange(STEP, 'value', value);
      assert.equal(formatBits(addressBits, family), written);
    }
  });
});

describe('checkSkipCerts', () => {
  test(`takes whole numbers from 0 to MAX_SKIP_CERTS (${MAX_SKIP_CERTS})`, () => {
    assert.equal(MAX_SKIP_CERTS, 255);
    for (const value of [0, 1, 254, 255]) checkSkipCerts(STEP, 'skipCerts', value);
  });

  test('refuses anything else', () => {
    for (const value of [-1, 256, 1.5, '1', 2 ** 80, Number.NaN, Infinity, null, undefined]) {
      refuses(() => {
        checkSkipCerts(STEP, 'extensions[0].skipCerts', value);
      }, /^sign certificate: extensions\[0\]\.skipCerts must be a whole number from 0 to 255: the number of certificates below this one before it applies$/);
    }
  });
});

describe('ipText', () => {
  test('writes IPv4 dotted and IPv6 as RFC 5952 does', () => {
    const cases: [string, string][] = [
      ['c0000201', '192.0.2.1'],
      ['00000000', '0.0.0.0'],
      ['20010db8000000000000000000000001', '2001:db8::1'],
      ['20010DB8000000000000000000000001', '2001:db8::1'],
      ['00000000000000000000000000000000', '::'],
      ['00000000000000000000000000000001', '::1'],
      ['20010db8000000000000000000000000', '2001:db8::'],
      // one zero group is never ::, and of two runs the longer, or the first of equal ones
      ['20010db8000000010001000100010001', '2001:db8:0:1:1:1:1:1'],
      ['20010000000000010000000000000001', '2001:0:0:1::1'],
      ['20010000000000010000000000010000', '2001::1:0:0:1:0'],
      ['fe800000000000000202b3fffe1e8329', 'fe80::202:b3ff:fe1e:8329'],
      // IPv4-mapped (RFC 5952 5), and the deprecated IPv4-compatible form in hex
      ['00000000000000000000ffffc0000201', '::ffff:192.0.2.1'],
      ['000000000000000000000000c0000201', '::c000:201'],
    ];
    for (const [octets, text] of cases) {
      assert.equal(ipText(octets), text, octets);
      // and signing takes it back as the same octets
      checkGeneralName('sign certificate', 'names[0]', { type: 'ip', value: text });
    }
  });

  test('refuses any other length', () => {
    for (const octets of ['', 'c00002', 'c000020101', '0'.repeat(30), 'zz000201']) {
      assert.throws(() => ipText(octets), /an IP address is 4 or 16 octets in hex/);
    }
  });
});

describe('ipRangeText', () => {
  test('writes the address and the prefix length', () => {
    assert.equal(ipRangeText('0a000000ff000000'), '10.0.0.0/8');
    assert.equal(ipRangeText('c0a80100ffffff00'), '192.168.1.0/24');
    assert.equal(ipRangeText('0000000000000000'), '0.0.0.0/0');
    assert.equal(ipRangeText('c0000201ffffffff'), '192.0.2.1/32');
    assert.equal(ipRangeText(`20010db8${'0'.repeat(24)}ffffffff${'0'.repeat(24)}`), '2001:db8::/32');
    assert.equal(ipRangeText(`${'0'.repeat(32)}${'0'.repeat(32)}`), '::/0');
    checkIpRange(
      'sign certificate',
      'permitted[0].value',
      ipRangeText(`20010db8${'0'.repeat(24)}ffffffff${'0'.repeat(24)}`),
    );
  });

  test('refuses a mask that is not a prefix, and any other length', () => {
    for (const octets of ['0a00000000ff0000', '0a000000ff00ff00', '0a000000fffffffe'.replace('fe', '7f')]) {
      assert.throws(() => ipRangeText(octets), /the mask isn't a prefix/);
    }
    for (const octets of ['0a000000', '0a000000ff0000', 'c00002010000']) {
      assert.throws(() => ipRangeText(octets), /an IP range is 8 or 32 octets/);
    }
  });
});

describe('ipOctets', () => {
  test('writes every address ipText and every range ipRangeText writes back to the octets they were read from', () => {
    // a seeded walk over octets, with runs of zero groups so :: and the IPv4-mapped form come up
    // in 32-bit arithmetic, so the product stays exact, and its high bits, the ones an LCG mixes
    let seed = 0x5eed;
    const next = () => {
      seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
      return seed >>> 16;
    };
    const octets = (count: number) =>
      Array.from({ length: count }, (_, at) => (next() % 3 === 0 && at < 12 ? 0 : next() % 256))
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join('');
    const mapped = `00000000000000000000ffff${octets(4)}`;
    for (const address of [mapped, ...Array.from({ length: 400 }, (_, at) => octets(at % 2 ? 4 : 16))]) {
      assert.equal(ipOctets(ipText(address)), address, ipText(address));
      const bits = address.length * 4;
      const prefix = next() % (bits + 1);
      const mask = ((1n << BigInt(bits)) - (1n << BigInt(bits - prefix))).toString(16).padStart(bits / 4, '0');
      const range = `${address}${mask}`;
      assert.equal(ipOctets(ipRangeText(range)), range, ipRangeText(range));
    }
  });

  test('reads the spellings ipText never writes, and an address with bits past its prefix as written', () => {
    assert.equal(ipOctets('0:0:0:0:0:0:0:1'), `${'0'.repeat(30)}01`);
    assert.equal(ipOctets('2001:0DB8::0001'), `20010db8${'0'.repeat(20)}0001`);
    assert.equal(ipOctets('::1.2.3.4'), `${'0'.repeat(24)}01020304`);
    assert.equal(ipOctets('64:ff9b::192.0.2.33'), `0064ff9b${'0'.repeat(16)}c0000221`);
    assert.equal(ipOctets('10.0.0.1/8'), '0a000001ff000000');
    assert.equal(ipOctets('::/0'), '0'.repeat(64));
  });

  test("refuses what isn't an address or a range", () => {
    for (const text of [
      '',
      'example.com',
      '1.2.3',
      '256.0.0.1',
      'fe80::1%eth0',
      '10.0.0.0/33',
      '::/129',
      '10.0.0.0/08',
      '10.0.0.0/',
      '10.0.0.0/8/8',
      '1::2::3',
    ]) {
      assert.throws(() => ipOctets(text), RangeError, text);
    }
    assert.throws(() => ipOctets(7 as never), RangeError);
  });
});
