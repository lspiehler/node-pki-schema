import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { ACCESS_METHODS, CRL_REASONS, checkAccess, checkPoints } from './locations.ts';

const STEP = 'sign certificate';
const URI = { type: 'uri', value: 'http://pki.example.com/ca.crl' };
const cn = (value: string) => [[{ type: 'commonName', value }]];

function refuses(run: () => unknown, message: RegExp): void {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Refusal, `expected a refusal matching ${String(message)}, got ${String(caught)}`);
  assert.equal(caught.code, 'INVALID_OPTION');
  assert.equal(caught.step, STEP);
  assert.match(caught.message, message);
}

describe('checkAccess', () => {
  const access = (list: unknown) => {
    checkAccess(STEP, 'access', list);
  };

  test('takes methods by name and object identifier, with any location', () => {
    assert.deepEqual(ACCESS_METHODS, ['caIssuers', 'ocsp']);
    access([
      { method: 'ocsp', location: { type: 'uri', value: 'http://o.example.com/a,b;c' } },
      { method: 'caIssuers', location: { type: 'dirName', value: cn('CA') } },
      { method: '1.2.3.4', location: { type: 'otherName', oid: '1.2.3', value: { utf8: 'é' } } },
      { method: 'ocsp', location: { type: 'uri', value: 'http://o2.example.com' } },
    ]);
  });

  test('refuses an empty list, unknown methods and missing locations', () => {
    for (const list of [[], undefined, {}]) {
      refuses(() => {
        access(list);
      }, /^sign certificate: access must be a non-empty list, such as \[\{ method: 'caIssuers', location: \{ type: 'uri', value: 'http:\/\/pki\.example\.com\/ca\.crt' \} \}\]$/);
    }
    for (const method of ['OCSP', 'toString', '1.2.x', 5, undefined]) {
      refuses(() => {
        access([{ method, location: URI }]);
      }, /access\[0\]\.method .* isn't allowed; use caIssuers, ocsp, or an object identifier/);
    }
    refuses(() => {
      access([{ method: 'ocsp' }]);
    }, /access\[0\]\.location must be a plain object/);
    refuses(() => {
      access([{ method: 'ocsp', location: URI, critical: true }]);
    }, /access\[0\] has no option "critical"; the options are method, location/);
  });
});

describe('checkPoints', () => {
  const points = (list: unknown) => {
    checkPoints(STEP, 'points', list);
  };

  test('takes several points, reasons and a CRL issuer', () => {
    points([
      {
        fullName: [
          { type: 'uri', value: 'http://crl.example.com/1,2.crl?a=$b' },
          { type: 'dirName', value: cn('CRL') },
        ],
        reasons: ['keyCompromise', 'cACompromise'],
      },
      { crlIssuer: [{ type: 'dirName', value: cn('Issuer') }] },
      { fullName: [URI], reasons: [...CRL_REASONS], crlIssuer: [{ type: 'dirName', value: cn('Issuer') }] },
    ]);
  });

  test('lists the reasons in ReasonFlags order', () => {
    assert.deepEqual(CRL_REASONS, [
      'keyCompromise',
      'cACompromise',
      'affiliationChanged',
      'superseded',
      'cessationOfOperation',
      'certificateHold',
      'privilegeWithdrawn',
      'aACompromise',
    ]);
  });

  test('refuses an empty list, and a point without a fullName or crlIssuer', () => {
    for (const list of [[], undefined, URI]) {
      refuses(() => {
        points(list);
      }, /^sign certificate: points must be a non-empty list, such as \[\{ fullName: \[\{ type: 'uri', value: 'http:\/\/pki\.example\.com\/ca\.crl' \}\] \}\]$/);
    }
    refuses(() => {
      points([{}]);
    }, /points\[0\] must have a fullName, a crlIssuer, or both \(RFC 5280 4\.2\.1\.13\)/);
    refuses(() => {
      points([{ reasons: ['superseded'] }]);
    }, /must have a fullName/);
    refuses(() => {
      points([{ fullName: [] }]);
    }, /points\[0\]\.fullName must be a non-empty list/);
    refuses(() => {
      points([{ crlIssuer: [] }]);
    }, /points\[0\]\.crlIssuer must be a non-empty list/);
    refuses(() => {
      points([{ fullName: [URI], url: 'x' }]);
    }, /points\[0\] has no option "url"; the options are fullName, reasons, crlIssuer/);
  });

  test('refuses reasons that are empty, unknown or repeated', () => {
    for (const reasons of [[], ['unused'], ['superseded', 'superseded'], 'superseded', ['toString'], [1]]) {
      refuses(() => {
        points([{ fullName: [URI], reasons }]);
      }, /points\[0\]\.reasons must be a non-empty list of different reasons from keyCompromise, .*, aACompromise; leave it out for a CRL that covers them all/);
    }
  });
});
