import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ERROR_CODES, PARSE_STEPS, Refusal, type ErrorCode } from './errors.ts';

describe('ERROR_CODES', () => {
  test('lists each error code once', () => {
    // a code missing here, or one that isn't an ErrorCode, fails the typecheck
    const every: Record<ErrorCode, true> = {
      OPENSSL_NOT_FOUND: true,
      OPENSSL_TOO_OLD: true,
      OPENSSL_FAILED: true,
      TIMEOUT: true,
      ABORTED: true,
      WORKING_FOLDER_FAILED: true,
      CSR_SIGNATURE_INVALID: true,
      INVALID_OPTION: true,
      UNREADABLE_INPUT: true,
    };
    assert.equal(new Set(ERROR_CODES).size, ERROR_CODES.length);
    assert.deepEqual([...ERROR_CODES].sort(), Object.keys(every).sort());
  });
});

describe('Refusal', () => {
  test('is an INVALID_OPTION error whose message is the step and the reason', () => {
    const refusal = new Refusal('sign certificate', 'serialNumber must be hex');
    assert.ok(refusal instanceof Error);
    assert.equal(refusal.name, 'Refusal');
    assert.equal(refusal.code, 'INVALID_OPTION');
    assert.equal(refusal.step, 'sign certificate');
    assert.equal(refusal.reason, 'serialNumber must be hex');
    assert.equal(refusal.message, 'sign certificate: serialNumber must be hex');
    assert.ok(ERROR_CODES.includes(refusal.code));
  });

  test('keeps a cause when one is given, and has none otherwise', () => {
    const cause = new Error('underlying');
    assert.equal(new Refusal('read key', 'bad', { cause }).cause, cause);
    assert.ok(!('cause' in new Refusal('read key', 'bad')));
    assert.ok(!('cause' in new Refusal('read key', 'bad', {})));
    assert.ok(!('cause' in new Refusal('read key', 'bad', { cause: undefined })));
  });
});

describe('PARSE_STEPS', () => {
  test('names the steps a reader fails in', () => {
    assert.deepEqual(PARSE_STEPS, { certificate: 'parse certificate', csr: 'parse CSR' });
  });
});
