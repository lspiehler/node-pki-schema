// Pins every refusal text crl.ts has, exactly (as texts.test.ts does for the other modules), and the checked values
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  CRL_EXTENSION_OIDS,
  CRL_OPTIONS,
  REVOCATION_REASONS,
  checkCrl,
  checkCrlNumber,
  type CreateCrlOptions,
  type CrlExtension,
} from './crl.ts';
import { Refusal } from './errors.ts';
import { CRL_REASONS } from './locations.ts';

const STEP = 'create CRL';

function refuses(run: () => unknown, reason: string): void {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Refusal, `expected a refusal, got ${String(caught)}`);
  assert.equal(caught.code, 'INVALID_OPTION');
  assert.equal(caught.step, STEP);
  assert.equal(caught.reason, reason);
  assert.equal(caught.message, `${STEP}: ${reason}`);
}

const BASE = {
  thisUpdate: '2026-12-24T18:00:00Z',
  nextUpdate: '2027-01-24T18:00:00Z',
  number: '0a',
  entries: [] as unknown[],
};

const check = (fields: Record<string, unknown>) => () => checkCrl(STEP, { ...BASE, ...fields });
const uri = (value: string) => ({ type: 'uri' as const, value });
const IDP = { name: 'issuingDistributionPoint', fullName: [uri('http://pki.example.com/1.crl')] };
const DELTA = { name: 'deltaCRLIndicator', baseCrlNumber: '09' };
const ALL_REASONS = Object.keys(REVOCATION_REASONS).join(', ');

describe('checkCrl', () => {
  test('returns compact times, lowercase numbers without leading zero octets, and the entries sorted', () => {
    const checked = checkCrl(STEP, {
      ...BASE,
      number: '000A',
      entries: [
        { serialNumber: '00FF01', revocationDate: '2026-12-01T12:00:00Z', reason: 'keyCompromise' },
        {
          serialNumber: '0a',
          revocationDate: '2050-01-01T00:00:00Z',
          invalidityDate: '2026-11-30T00:00:00Z',
        },
      ],
    });
    assert.deepEqual(checked, {
      thisUpdate: '20261224180000Z',
      nextUpdate: '20270124180000Z',
      number: '0a',
      entries: [
        { index: 1, serialNumber: '0a', revocationDate: '20500101000000Z', invalidityDate: '20261130000000Z' },
        { index: 0, serialNumber: 'ff01', revocationDate: '20261201120000Z', reason: 'keyCompromise' },
      ],
      extensions: [],
    });
  });

  test("takes the emails 'copy' and 'move', which are keywords only in a subjectAltName", () => {
    const names = [
      { type: 'email', value: 'copy' },
      { type: 'email', value: 'move' },
    ];
    const checked = checkCrl(STEP, {
      ...BASE,
      entries: [{ serialNumber: '0a', revocationDate: '2026-12-01T12:00:00Z', certificateIssuer: names }],
      extensions: [
        { name: 'issuingDistributionPoint', fullName: names, indirectCRL: true },
        { name: 'freshestCRL', points: [{ fullName: names }] },
      ],
    });
    assert.deepEqual(checked.entries[0]?.certificateIssuer, names);
  });

  test('takes an empty CRL and every reason but removeFromCRL outside a delta CRL', () => {
    assert.deepEqual(checkCrl(STEP, BASE).entries, []);
    const reasons = Object.keys(REVOCATION_REASONS).filter((reason) => reason !== 'removeFromCRL');
    const entries = reasons.map((reason, i) => ({
      serialNumber: (i + 1).toString(16).padStart(2, '0'),
      revocationDate: '2026-12-01T12:00:00Z',
      reason,
    }));
    assert.deepEqual(
      checkCrl(STEP, { ...BASE, entries }).entries.map(({ reason }) => reason),
      reasons,
    );
  });

  test('sorts the entries by serial number as unsigned integers, as OpenSSL issues them', () => {
    const serials = ['0100', 'FF', '7f', '80', '00ffff', '01', `7f${'ff'.repeat(19)}`];
    const entries = serials.map((serialNumber) => ({ serialNumber, revocationDate: BASE.thisUpdate }));
    assert.deepEqual(
      checkCrl(STEP, { ...BASE, entries }).entries.map(({ serialNumber }) => serialNumber),
      ['01', '7f', '80', 'ff', '0100', 'ffff', `7f${'ff'.repeat(19)}`],
    );
  });

  test('lowercases the CRL number and drops leading zero octets, 00 staying for zero', () => {
    assert.equal(checkCrl(STEP, { ...BASE, number: '00AB' }).number, 'ab');
    for (const [given, expected] of [
      ['0005', '05'],
      ['0000', '00'],
      ['000080', '80'],
      [`${'00'.repeat(128)}01`, '01'],
      ['00'.repeat(128), '00'],
    ]) {
      assert.equal(checkCrlNumber(STEP, 'number', given), expected, given);
    }
  });

  test('refuses a hold instruction', () => {
    refuses(
      check({
        entries: [{ serialNumber: '01', revocationDate: BASE.thisUpdate, holdInstructionCode: '1.2.840.10040.2.2' }],
      }),
      "entries[0].holdInstructionCode isn't supported: RFC 5280 dropped hold instructions; leave it out, certificateHold needs none",
    );
  });

  test('keeps the entries of a reason partition to its reasons, removeFromCRL aside in a delta CRL', () => {
    const scope = { name: 'issuingDistributionPoint', onlySomeReasons: ['keyCompromise', 'superseded'] };
    const text =
      "entries[0].reason must be one of the issuingDistributionPoint's onlySomeReasons (keyCompromise, superseded), the only reasons this CRL covers (RFC 5280 5.2.5); give one of them, or list the certificate in the CRL for its reason";
    for (const reason of [undefined, 'unspecified', 'cACompromise']) {
      refuses(
        check({ entries: [{ serialNumber: '01', revocationDate: BASE.thisUpdate, reason }], extensions: [scope] }),
        text,
      );
    }
    const entries = [
      { serialNumber: '01', revocationDate: BASE.thisUpdate, reason: 'superseded' },
      { serialNumber: '02', revocationDate: BASE.thisUpdate, reason: 'removeFromCRL' },
    ];
    assert.equal(checkCrl(STEP, { ...BASE, entries, extensions: [scope, DELTA] }).entries.length, 2);
  });

  test('in an indirect CRL, takes a serial number once per issuer', () => {
    const indirect = { ...IDP, indirectCRL: true };
    const other = (name: string) => [{ type: 'dirName', value: [[{ type: 'commonName', value: name }]] }];
    const entries = [
      { serialNumber: '01', revocationDate: BASE.thisUpdate, certificateIssuer: other('CA 2') },
      { serialNumber: '01', revocationDate: BASE.thisUpdate },
      { serialNumber: '01', revocationDate: BASE.thisUpdate, certificateIssuer: other('CA 3') },
    ];
    // a stable sort: one serial number keeps the order given
    assert.deepEqual(
      checkCrl(STEP, { ...BASE, entries, extensions: [indirect] }).entries.map((entry) => entry.certificateIssuer),
      [other('CA 2'), undefined, other('CA 3')],
    );
    refuses(
      check({
        entries: [
          ...entries,
          {
            serialNumber: '0001',
            revocationDate: BASE.thisUpdate,
            certificateIssuer: [{ value: [[{ value: 'CA 2', type: 'commonName' }]], type: 'dirName' }],
          },
        ],
        extensions: [indirect],
      }),
      'entries[3].serialNumber is the serial number of entries[0] again, from the same issuer; list each certificate once',
    );
  });

  test('gives each RFC 5280 reason its code', () => {
    assert.deepEqual(Object.values(REVOCATION_REASONS), [0, 1, 2, 3, 4, 5, 6, 8, 9, 10]);
  });

  test('takes removeFromCRL in a delta CRL', () => {
    const entries = [{ serialNumber: '01', revocationDate: '2026-12-01T12:00:00Z', reason: 'removeFromCRL' }];
    assert.equal(checkCrl(STEP, { ...BASE, entries, extensions: [DELTA] }).entries[0]?.reason, 'removeFromCRL');
  });

  test('refuses times that are not real UTC times, and a nextUpdate not after thisUpdate', () => {
    refuses(
      check({ thisUpdate: '2026-12-24 18:00:00' }),
      'thisUpdate must be a real UTC time to the second, such as 2026-12-17T18:00:00Z',
    );
    refuses(
      check({ nextUpdate: undefined }),
      'nextUpdate must be a real UTC time to the second, such as 2026-12-17T18:00:00Z',
    );
    refuses(
      check({ nextUpdate: BASE.thisUpdate }),
      'nextUpdate must be later than thisUpdate; give a later nextUpdate',
    );
    refuses(
      check({ entries: [{ serialNumber: '01', revocationDate: '2026-02-30T00:00:00Z' }] }),
      'entries[0].revocationDate must be a real UTC time to the second, such as 2026-12-17T18:00:00Z',
    );
    refuses(
      check({ entries: [{ serialNumber: '01', revocationDate: BASE.thisUpdate, invalidityDate: 1 }] }),
      'entries[0].invalidityDate must be a real UTC time to the second, such as 2026-12-17T18:00:00Z',
    );
  });

  test('refuses numbers that are not 00 to 20 bytes', () => {
    const text =
      'number must be hex in whole bytes, a non-negative integer of at most 20 bytes, such as 1a; give each CRL of the CA a higher number';
    for (const number of [undefined, 10, '', 'a', '0g', '-01', `80${'00'.repeat(19)}`, '01'.repeat(21)]) {
      refuses(check({ number }), text);
    }
    assert.equal(checkCrlNumber(STEP, 'number', '0000'), '00');
    assert.equal(checkCrlNumber(STEP, 'number', `7f${'ff'.repeat(19)}`), `7f${'ff'.repeat(19)}`);
    assert.equal(checkCrlNumber(STEP, 'number', `00${'ff'.repeat(19)}`), 'ff'.repeat(19));
  });

  test('refuses entries that are not a list of revoked certificates', () => {
    refuses(
      check({ entries: undefined }),
      'entries must be a list of revoked certificates; an empty list makes a CRL that revokes nothing',
    );
    refuses(check({ entries: ['01'] }), 'entries[0] must be a plain object');
    refuses(
      check({ entries: [{ serialNumber: '01', revocationDate: BASE.thisUpdate, holdInstruction: 'x' }] }),
      'entries[0] has no option "holdInstruction"; the options are serialNumber, revocationDate, reason, invalidityDate, certificateIssuer',
    );
  });

  test('refuses serial numbers that are not positive and at most 20 bytes', () => {
    for (const serialNumber of [undefined, '00', '1', 'zz', `80${'00'.repeat(19)}`]) {
      refuses(
        check({ entries: [{ serialNumber, revocationDate: BASE.thisUpdate }] }),
        "entries[0].serialNumber must be the revoked certificate's serial number in hex: whole bytes, above zero and at most 20 bytes as a positive integer, such as 0a1b2c",
      );
    }
  });

  test('refuses a serial number listed twice, whatever its leading zeros and case', () => {
    refuses(
      check({
        entries: [
          { serialNumber: '0a1B', revocationDate: BASE.thisUpdate },
          { serialNumber: '02', revocationDate: BASE.thisUpdate },
          { serialNumber: '000A1b', revocationDate: BASE.thisUpdate },
        ],
      }),
      'entries[2].serialNumber is the serial number of entries[0] again; list each certificate once',
    );
  });

  test('refuses unknown reasons, and removeFromCRL outside a delta CRL', () => {
    for (const reason of ['KeyCompromise', 'holdInstruction', 7, '']) {
      refuses(
        check({ entries: [{ serialNumber: '01', revocationDate: BASE.thisUpdate, reason }] }),
        `entries[0].reason must be one of ${ALL_REASONS}; leave it out when there is no reason to give`,
      );
    }
    refuses(
      check({ entries: [{ serialNumber: '01', revocationDate: BASE.thisUpdate, reason: 'removeFromCRL' }] }),
      'entries[0].reason removeFromCRL belongs only in a delta CRL (RFC 5280 5.3.1); add a deltaCRLIndicator extension, or give another reason',
    );
  });

  test('takes certificateIssuer only in an indirect CRL', () => {
    const entry = {
      serialNumber: '01',
      revocationDate: BASE.thisUpdate,
      certificateIssuer: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'Other CA' }]] }],
    };
    const indirect = { ...IDP, indirectCRL: true };
    assert.deepEqual(
      checkCrl(STEP, { ...BASE, entries: [entry], extensions: [indirect] }).entries[0]?.certificateIssuer,
      entry.certificateIssuer,
    );
    const fix =
      'entries[0].certificateIssuer belongs only in an indirect CRL (RFC 5280 5.3.3); add an issuingDistributionPoint extension with indirectCRL: true, or leave it out';
    refuses(check({ entries: [entry] }), fix);
    refuses(check({ entries: [entry], extensions: [{ ...IDP, indirectCRL: false }] }), fix);
    refuses(
      check({ entries: [{ ...entry, certificateIssuer: [] }], extensions: [indirect] }),
      "entries[0].certificateIssuer must be a non-empty list of names, such as [{ type: 'dns', value: 'host01.example.com' }]",
    );
  });
});

describe('CRL extensions', () => {
  test('take each named extension and a custom one', () => {
    const extensions: CrlExtension[] = [
      { name: 'authorityKeyIdentifier', keyIdentifier: 'a1b2', critical: false },
      {
        name: 'issuingDistributionPoint',
        critical: true,
        fullName: [uri('http://pki.example.com/1.crl')],
        onlyContainsUserCerts: true,
        onlySomeReasons: ['keyCompromise', 'cACompromise'],
        indirectCRL: true,
      },
      { name: 'freshestCRL', points: [{ fullName: [uri('http://pki.example.com/delta.crl')] }] },
      { oid: '1.3.6.1.4.1.311.21.1', critical: false, der: '020100' },
    ];
    assert.deepEqual(checkCrl(STEP, { ...BASE, extensions }).extensions, extensions);
    const relative: CrlExtension = {
      name: 'issuingDistributionPoint',
      nameRelativeToCRLIssuer: [{ type: 'organizationalUnitName', value: 'Partition 1' }],
      onlyContainsCACerts: true,
    };
    assert.deepEqual(checkCrl(STEP, { ...BASE, extensions: [relative, DELTA] }).extensions, [relative, DELTA]);
    for (const flag of ['onlyContainsAttributeCerts', 'indirectCRL']) {
      const only = [{ name: 'issuingDistributionPoint', [flag]: true }];
      assert.equal(checkCrl(STEP, { ...BASE, extensions: only }).extensions.length, 1);
    }
  });

  test('know the object identifiers RFC 5280 gives them', () => {
    assert.deepEqual(CRL_EXTENSION_OIDS, {
      authorityKeyIdentifier: '2.5.29.35',
      issuingDistributionPoint: '2.5.29.28',
      deltaCRLIndicator: '2.5.29.27',
      freshestCRL: '2.5.29.46',
      cRLNumber: '2.5.29.20',
      reasonCode: '2.5.29.21',
      holdInstructionCode: '2.5.29.23',
      invalidityDate: '2.5.29.24',
      certificateIssuer: '2.5.29.29',
    });
  });

  test('refuse a list that is not one, an item that is not an extension, and an extension twice', () => {
    refuses(
      check({ extensions: {} }),
      "extensions must be a list of CRL extensions, such as [{ name: 'authorityKeyIdentifier' }]",
    );
    refuses(check({ extensions: [null] }), 'extensions[0] must be an object with a name, or an oid and der');
    refuses(
      check({ extensions: [{ name: 'cRLNumber' }] }),
      'extensions[0].name "cRLNumber" isn\'t a CRL extension this version writes; use authorityKeyIdentifier, issuingDistributionPoint, deltaCRLIndicator, freshestCRL, or { oid, critical, der }',
    );
    refuses(
      check({ extensions: [{ name: 'authorityKeyIdentifier', points: [] }] }),
      'extensions[0] has no option "points"; the options are name, critical, keyIdentifier',
    );
    refuses(
      check({
        extensions: [
          { oid: '1.2.3.4', critical: false, der: '0500' },
          { oid: '1.2.3.4', critical: true, der: '0500' },
        ],
      }),
      'extensions[1] is extension 1.2.3.4 again; list each extension once',
    );
    refuses(
      check({ extensions: [{ name: 'authorityKeyIdentifier' }, { name: 'authorityKeyIdentifier' }] }),
      'extensions[1] is extension 2.5.29.35 again; list each extension once',
    );
  });

  test('refuse the criticality RFC 5280 rules out', () => {
    refuses(
      check({ extensions: [{ name: 'authorityKeyIdentifier', critical: true }] }),
      'extensions[0].critical must be false: authorityKeyIdentifier is never critical (RFC 5280 5.2.1); leave critical out',
    );
    refuses(
      check({ extensions: [{ ...IDP, critical: false }] }),
      'extensions[0].critical must be true: issuingDistributionPoint is always critical (RFC 5280 5.2.5); leave critical out',
    );
    refuses(
      check({ extensions: [{ ...DELTA, critical: false }] }),
      'extensions[0].critical must be true: deltaCRLIndicator is always critical (RFC 5280 5.2.4); leave critical out',
    );
    refuses(
      check({ extensions: [{ name: 'freshestCRL', critical: 'yes', points: [] }] }),
      'extensions[0].critical must be false: freshestCRL is never critical (RFC 5280 5.2.6); leave critical out',
    );
  });

  test('refuse a key identifier that is not 1 to 64 bytes in hex', () => {
    for (const keyIdentifier of ['', 'a', 'zz', 'aa'.repeat(65)]) {
      refuses(
        check({ extensions: [{ name: 'authorityKeyIdentifier', keyIdentifier }] }),
        "extensions[0].keyIdentifier must be 1 to 64 bytes in hex, such as a1b2c3; leave it out to copy the CA certificate's subjectKeyIdentifier",
      );
    }
  });

  test('refuse an issuingDistributionPoint RFC 5280 rules out', () => {
    refuses(
      check({ extensions: [{ name: 'issuingDistributionPoint' }] }),
      'extensions[0] must say what the CRL covers: a fullName, a nameRelativeToCRLIssuer, onlySomeReasons, or a flag set to true (RFC 5280 5.2.5 forbids an empty one); or leave the extension out',
    );
    refuses(
      check({ extensions: [{ name: 'issuingDistributionPoint', indirectCRL: false, onlyContainsCACerts: false }] }),
      'extensions[0] must say what the CRL covers: a fullName, a nameRelativeToCRLIssuer, onlySomeReasons, or a flag set to true (RFC 5280 5.2.5 forbids an empty one); or leave the extension out',
    );
    refuses(
      check({ extensions: [{ ...IDP, nameRelativeToCRLIssuer: [{ type: 'commonName', value: 'x' }] }] }),
      'extensions[0] can have a fullName or a nameRelativeToCRLIssuer, not both (RFC 5280 5.2.5); keep one',
    );
    refuses(
      check({ extensions: [{ ...IDP, fullName: [] }] }),
      "extensions[0].fullName must be a non-empty list of names, such as [{ type: 'dns', value: 'host01.example.com' }]",
    );
    refuses(
      check({ extensions: [{ name: 'issuingDistributionPoint', nameRelativeToCRLIssuer: [] }] }),
      "extensions[0].nameRelativeToCRLIssuer must be a non-empty list of attributes, such as [{ type: 'commonName', value: 'host01' }]",
    );
    refuses(
      check({
        extensions: [
          { name: 'issuingDistributionPoint', nameRelativeToCRLIssuer: [{ type: 'countryName', value: 'USA' }] },
        ],
      }),
      'extensions[0].nameRelativeToCRLIssuer[0].value must be exactly 2 characters for countryName',
    );
    for (const flag of ['onlyContainsUserCerts', 'onlyContainsCACerts', 'onlyContainsAttributeCerts', 'indirectCRL']) {
      refuses(check({ extensions: [{ ...IDP, [flag]: 'true' }] }), `extensions[0].${flag} must be true or false`);
    }
    refuses(
      check({ extensions: [{ ...IDP, onlyContainsUserCerts: true, onlyContainsCACerts: true }] }),
      'extensions[0] can set only one of onlyContainsUserCerts, onlyContainsCACerts, onlyContainsAttributeCerts to true (RFC 5280 5.2.5); make a CRL for each',
    );
    for (const onlySomeReasons of [[], ['unspecified'], ['keyCompromise', 'keyCompromise'], 'keyCompromise']) {
      refuses(
        check({ extensions: [{ ...IDP, onlySomeReasons }] }),
        `extensions[0].onlySomeReasons must be a non-empty list of different reasons from ${CRL_REASONS.join(', ')}; leave it out for a CRL that covers them all`,
      );
    }
  });

  test('refuse a deltaCRLIndicator whose base is not an earlier CRL', () => {
    refuses(
      check({ extensions: [{ ...DELTA, baseCrlNumber: 9 }] }),
      'extensions[0].baseCrlNumber must be hex in whole bytes, a non-negative integer of at most 20 bytes, such as 1a; give the number of the complete CRL this delta builds on',
    );
    for (const baseCrlNumber of ['0a', '000A', 'ff']) {
      refuses(
        check({ extensions: [{ ...DELTA, baseCrlNumber }] }),
        'extensions[0].baseCrlNumber must be lower than number: a delta CRL lists the changes since an earlier complete CRL (RFC 5280 5.2.4); give the number of the complete CRL this delta builds on',
      );
    }
    assert.deepEqual(checkCrl(STEP, { ...BASE, extensions: [{ ...DELTA, baseCrlNumber: '00' }] }).extensions, [
      { ...DELTA, baseCrlNumber: '00' },
    ]);
  });

  test('return baseCrlNumber normalized, in a copy', () => {
    for (const [given, expected] of [
      ['0005', '05'],
      ['0000', '00'],
      ['000080', '80'],
      [`${'00'.repeat(128)}01`, '01'],
      ['0A', '0a'],
    ]) {
      const extension = { ...DELTA, baseCrlNumber: given };
      const extensions = [extension];
      const checked = checkCrl(STEP, { ...BASE, number: '0100', extensions });
      assert.deepEqual(checked.extensions, [{ ...DELTA, baseCrlNumber: expected }], given);
      assert.equal(extension.baseCrlNumber, given);
    }
  });

  test('refuse a freshestCRL in a delta CRL, or with reasons or crlIssuer', () => {
    const freshest = { name: 'freshestCRL', points: [{ fullName: [uri('http://pki.example.com/d.crl')] }] };
    refuses(
      check({ extensions: [DELTA, freshest] }),
      "extensions[1] is freshestCRL, which a delta CRL can't have (RFC 5280 5.2.6); leave it out of CRLs with a deltaCRLIndicator",
    );
    refuses(
      check({ extensions: [{ ...freshest, points: [{ fullName: [uri('http://a')], reasons: ['keyCompromise'] }] }] }),
      "extensions[0].points[0] can't have reasons or crlIssuer in freshestCRL (RFC 5280 5.2.6); give only its fullName",
    );
    refuses(
      check({ extensions: [{ ...freshest, points: [{ crlIssuer: [uri('http://a')] }] }] }),
      "extensions[0].points[0] can't have reasons or crlIssuer in freshestCRL (RFC 5280 5.2.6); give only its fullName",
    );
    refuses(
      check({ extensions: [{ ...freshest, points: [{ fullName: [uri('http://a')], reasons: [] }] }] }),
      "extensions[0].points[0] can't have reasons or crlIssuer in freshestCRL (RFC 5280 5.2.6); give only its fullName",
    );
    refuses(
      check({ extensions: [{ ...freshest, points: [{ fullName: [uri('http://a')], distributionPoint: 'x' }] }] }),
      'extensions[0].points[0] has no option "distributionPoint"; the options are fullName',
    );
    refuses(
      check({ extensions: [{ ...freshest, points: [{}] }] }),
      'extensions[0].points[0] needs a fullName: the names of the delta CRLs, usually their URLs',
    );
    refuses(
      check({ extensions: [{ ...freshest, points: [{ fullName: [] }] }] }),
      "extensions[0].points[0].fullName must be a non-empty list of names, such as [{ type: 'dns', value: 'host01.example.com' }]",
    );
    refuses(
      check({ extensions: [{ ...freshest, points: [] }] }),
      "extensions[0].points must be a non-empty list, such as [{ fullName: [{ type: 'uri', value: 'http://pki.example.com/delta.crl' }] }]",
    );
  });

  test('refuse a custom extension that is a named one, or not one DER element', () => {
    refuses(
      check({ extensions: [{ oid: '2.5.29.20', critical: false, der: '020101' }] }),
      'extensions[0].oid 2.5.29.20 is cRLNumber; give it as the number option',
    );
    refuses(
      check({ extensions: [{ oid: '2.5.29.28', critical: true, der: '3000' }] }),
      "extensions[0].oid 2.5.29.28 is issuingDistributionPoint; write it as { name: 'issuingDistributionPoint', ... }",
    );
    refuses(
      check({ extensions: [{ oid: '2.5.29.21', critical: false, der: '0a0101' }] }),
      'extensions[0].oid 2.5.29.21 is reasonCode; it belongs in an entry: give it as entries[].reason',
    );
    refuses(
      check({ extensions: [{ oid: '2.5.29.29', critical: true, der: '3000' }] }),
      'extensions[0].oid 2.5.29.29 is certificateIssuer; it belongs in an entry: give it as entries[].certificateIssuer',
    );
    refuses(
      check({ extensions: [{ oid: '2.5.29.24', critical: false, der: '180f32303236313133303030303030305a' }] }),
      'extensions[0].oid 2.5.29.24 is invalidityDate; it belongs in an entry: give it as entries[].invalidityDate',
    );
    refuses(
      check({ extensions: [{ oid: '2.5.29.23', critical: false, der: '06072a8648ce380202' }] }),
      "extensions[0].oid 2.5.29.23 is holdInstructionCode; it belongs in an entry, and this version doesn't write it; leave it out",
    );
    refuses(
      check({ extensions: [{ oid: '1.2', critical: false, der: '0500', extra: 1 }] }),
      'extensions[0] has no option "extra"; the options are oid, critical, der',
    );
    refuses(
      check({ extensions: [{ oid: 'x', critical: false, der: '0500' }] }),
      'extensions[0].oid must be an object identifier in dotted form, such as 1.3.6.1.4.1.311.20.2.3',
    );
    refuses(check({ extensions: [{ oid: '1.2.3', der: '0500' }] }), 'extensions[0].critical must be true or false');
    refuses(
      check({ extensions: [{ oid: '1.2.3', critical: false, der: '05000500' }] }),
      "extensions[0].der must be one DER element in hex with a minimal tag and length (the extnValue's content), such as 0500 for NULL",
    );
  });
});

describe('CRL_OPTIONS', () => {
  test('names exactly the fields of CreateCrlOptions', () => {
    // a field added to the type and not to the list, or the other way round, fails the typecheck
    const fields = {
      ca: true,
      thisUpdate: true,
      nextUpdate: true,
      number: true,
      entries: true,
      extensions: true,
      signature: true,
      signal: true,
    } satisfies Record<keyof CreateCrlOptions, true>;
    assert.deepEqual([...CRL_OPTIONS].sort(), Object.keys(fields).sort());
  });
});
