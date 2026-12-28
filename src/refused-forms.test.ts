// The expected bytes are written with test-der.ts, not with the der.ts under test.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { checkExtension, checkExtensions } from './extensions.ts';
import { signOptionsFrom, signingExtension, type ParsedCertificate, type ParsedExtension } from './parsed.ts';
import { refusedFormDer } from './refused-forms.ts';
import { integer, oid, seq, tlv } from './test-der.ts';

const convert = (extension: ParsedExtension) => signingExtension(extension, 'extension');
const ia5 = (text: string) => tlv(0x16, Buffer.from(text, 'latin1'));

describe('an extension signing refuses typed', () => {
  const REPEATED: [what: string, ParsedExtension, string, Buffer][] = [
    [
      'a path length without ca',
      { name: 'basicConstraints', critical: true, ca: false, pathLength: 0 },
      '2.5.29.19',
      seq(integer(0n)),
    ],
    [
      'a long path length without ca',
      { name: 'basicConstraints', critical: false, ca: false, pathLength: Number.MAX_SAFE_INTEGER },
      '2.5.29.19',
      seq(integer(BigInt(Number.MAX_SAFE_INTEGER))),
    ],
    [
      'a usage twice, by name and identifier',
      {
        name: 'extendedKeyUsage',
        critical: false,
        usages: ['serverAuth', '1.2.840.113549.1.1', 'serverAuth', '1.3.6.1.5.5.7.3.1'],
      },
      '2.5.29.37',
      seq(oid('1.3.6.1.5.5.7.3.1'), oid('1.2.840.113549.1.1'), oid('1.3.6.1.5.5.7.3.1'), oid('1.3.6.1.5.5.7.3.1')),
    ],
    [
      'a TLS feature twice',
      { name: 'tlsFeature', critical: false, features: ['status_request', 200, 5] },
      '1.3.6.1.5.5.7.1.24',
      seq(integer(5n), integer(200n), integer(5n)),
    ],
    [
      'an application policy twice',
      { name: 'microsoftApplicationPolicies', critical: false, policies: [{ oid: '1.2.3' }, { oid: '1.2.3' }] },
      '1.3.6.1.4.1.311.21.10',
      seq(seq(oid('1.2.3')), seq(oid('1.2.3'))),
    ],
    [
      'a policy twice, with every kind of qualifier',
      {
        name: 'certificatePolicies',
        critical: false,
        policies: [
          { oid: '2.23.140.1.2.1', qualifiers: [{ cps: 'http://cps.example' }] },
          {
            oid: '2.23.140.1.2.1',
            qualifiers: [
              { userNotice: { explicitText: 'é', encoding: 'utf8', organization: 'Org', noticeNumbers: [1, 300] } },
              { userNotice: { explicitText: 'vis', encoding: 'visible' } },
              { userNotice: { explicitText: 'bé', encoding: 'bmp' } },
              { userNotice: { organization: 'Org' } },
            ],
          },
        ],
      },
      '2.5.29.32',
      seq(
        seq(oid('2.23.140.1.2.1'), seq(seq(oid('1.3.6.1.5.5.7.2.1'), ia5('http://cps.example')))),
        seq(
          oid('2.23.140.1.2.1'),
          seq(
            seq(
              oid('1.3.6.1.5.5.7.2.2'),
              seq(seq(ia5('Org'), seq(integer(1n), integer(300n))), tlv(0x0c, Buffer.from('é'))),
            ),
            seq(oid('1.3.6.1.5.5.7.2.2'), seq(tlv(0x1a, Buffer.from('vis')))),
            seq(oid('1.3.6.1.5.5.7.2.2'), seq(tlv(0x1e, Buffer.from('006200e9', 'hex')))),
            seq(oid('1.3.6.1.5.5.7.2.2'), seq(seq(ia5('Org'), seq()))),
          ),
        ),
      ),
    ],
  ];

  for (const [what, extension, identifier, der] of REPEATED) {
    test(`${what} becomes der, which signing takes`, () => {
      assert.throws(() => checkExtension('sign certificate', 'extension', extension), Refusal);
      const options = convert(extension);
      assert.deepEqual(options, { oid: identifier, critical: extension.critical, der: der.toString('hex') });
      checkExtensions('sign certificate', 'extensions', [options], 'certificate');
    });
  }

  test('numbers and identifiers at the edges of their DER, and what the check takes as left out', () => {
    const features = [127, 128, 255, 256, 32767, 32768, 65535, 127];
    assert.equal(
      refusedFormDer({ name: 'tlsFeature', features: ['status_request_v2', ...features] }),
      seq(...[17, ...features].map((feature) => integer(BigInt(feature)))).toString('hex'),
    );
    const usages = ['2.999', '2.999.3', '2.39', '2.40', '1.39.127', '1.39.128', '2.999'];
    assert.equal(
      refusedFormDer({ name: 'extendedKeyUsage', usages }),
      `301c06028837060388370306017706017806024f7f06034f810006028837`,
    );
    const userNotice = { explicitText: 'é' };
    const policy = { oid: '1.2.3', qualifiers: [{ cps: undefined, userNotice }] };
    assert.equal(
      refusedFormDer({ name: 'certificatePolicies', policies: [policy, { oid: '1.2.3' }] } as never),
      seq(
        seq(oid('1.2.3'), seq(seq(oid('1.3.6.1.5.5.7.2.2'), seq(tlv(0x0c, Buffer.from('é')))))),
        seq(oid('1.2.3')),
      ).toString('hex'),
    );
  });

  test('a long list keeps its bytes, with a length in the long form', () => {
    const usages = Array.from({ length: 200 }, () => 'clientAuth');
    const der = seq(...usages.map(() => oid('1.3.6.1.5.5.7.3.2')));
    assert.deepEqual(convert({ name: 'extendedKeyUsage', critical: false, usages }), {
      oid: '2.5.29.37',
      critical: false,
      der: der.toString('hex'),
    });
  });

  test('one too long for a raw form is refused, not cut', () => {
    const usages = Array.from({ length: 7000 }, () => 'clientAuth');
    assert.throws(
      () => convert({ name: 'extendedKeyUsage', critical: false, usages }),
      /^Refusal: convert parse result: extension isn't one DER element of at most 65536 bytes/,
    );
    // more items than der holds of any size aren't written at all, and signing's own check refuses the list
    assert.equal(refusedFormDer({ name: 'tlsFeature', features: Array.from({ length: 21846 }, () => 5) }), undefined);
  });

  test('signOptionsFrom gives it so, and leaves the others typed', () => {
    const parsed = {
      subject: [],
      validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' },
      extensions: [
        { name: 'extendedKeyUsage', critical: false, usages: ['clientAuth', 'clientAuth'] },
        { name: 'basicConstraints', critical: true, ca: true, pathLength: 1 },
      ],
    } as unknown as ParsedCertificate;
    const { extensions } = signOptionsFrom({ ...parsed, version: 3 });
    assert.deepEqual(extensions, [
      { oid: '2.5.29.37', critical: false, der: '301406082b0601050507030206082b06010505070302' },
      { name: 'basicConstraints', critical: true, ca: true, pathLength: 1 },
    ]);
  });
});

describe('an extension that stays as it is', () => {
  test('one signing takes', () => {
    const taken: Parameters<typeof refusedFormDer>[0][] = [
      { name: 'basicConstraints', ca: true, pathLength: 0 },
      { name: 'basicConstraints', ca: false },
      { name: 'extendedKeyUsage', usages: ['clientAuth', 'serverAuth'] },
      { name: 'ocspNoCheck' },
    ];
    for (const extension of taken) assert.equal(refusedFormDer(extension), undefined);
  });

  test('one wrong in another way, so its own check says what', () => {
    for (const extension of [
      { name: 'basicConstraints', ca: false, pathLength: -1 },
      { name: 'basicConstraints', ca: 'no', pathLength: 1 },
      { name: 'basicConstraints', pathLength: 1 },
      { name: 'basicConstraints', ca: null, pathLength: 1 },
      { name: 'basicConstraints', ca: 0, pathLength: 1 },
      { name: 'extendedKeyUsage', usages: [] },
      { name: 'extendedKeyUsage', usages: 'clientAuth' },
      { name: 'extendedKeyUsage', usages: ['clientAuth', 'clientAuth', 'x'] },
      // eslint-disable-next-line no-sparse-arrays
      { name: 'extendedKeyUsage', usages: ['clientAuth', , 'clientAuth'] },
      { name: 'tlsFeature', features: [5, 5, -1] },
      { name: 'tlsFeature' },
      { name: 'certificatePolicies', policies: [{ oid: '1.2.3' }, { oid: '1.2.3', qualifiers: [] }] },
      { name: 'certificatePolicies', policies: [null, null] },
      { name: 'certificatePolicies', policies: [{ oid: '1.2.3', qualifiers: new Array(1) }, { oid: '1.2.3' }] },
      { name: 'microsoftSid', sid: 'x' },
      { name: 'keyUsage', usages: ['cRLSign', 'cRLSign'] },
    ]) {
      assert.equal(refusedFormDer(extension as never), undefined, JSON.stringify(extension));
    }
  });
});
