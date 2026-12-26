import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  checkAscii,
  checkChoice,
  checkFields,
  checkOid,
  checkSignal,
  checkText,
  isAscii,
  isHex,
  isOid,
  isTime,
  MAX_SHOWN,
  quoted,
  shown,
  snapshot,
} from './checks.ts';
import { Refusal } from './errors.ts';

const STEP = 'sign certificate';

/** Runs `run`, which must throw a Refusal for STEP whose message matches `message` */
function refuses(run: () => unknown, message: RegExp, step = STEP): Refusal {
  try {
    run();
  } catch (error) {
    assert.ok(error instanceof Refusal, String(error));
    assert.equal(error.code, 'INVALID_OPTION');
    assert.equal(error.name, 'Refusal');
    assert.equal(error.step, step);
    assert.equal(error.message, `${step}: ${error.reason}`);
    assert.match(error.message, message);
    return error;
  }
  return assert.fail(`expected a refusal matching ${String(message)}`);
}

describe('Refusal', () => {
  test('carries the code, the step and the reason, and reads as the step then the reason', () => {
    const cause = new Error('inner');
    const refusal = new Refusal('create CSR', 'subject must be a list', { cause });
    assert.ok(refusal instanceof Error);
    assert.equal(refusal.code, 'INVALID_OPTION');
    assert.equal(refusal.step, 'create CSR');
    assert.equal(refusal.reason, 'subject must be a list');
    assert.equal(refusal.message, 'create CSR: subject must be a list');
    assert.equal(refusal.cause, cause);
    assert.ok(!('cause' in new Refusal('a', 'b')));
  });
});

describe('isHex', () => {
  test('takes hex digits in whole bytes, in either case', () => {
    for (const value of ['00', 'ab', 'AB', '0a1B2c', 'ff'.repeat(1000)]) assert.ok(isHex(value), value);
  });

  test('refuses an empty string, half bytes and anything but hex digits', () => {
    for (const value of ['', '0', 'abc', 'xy', '0x01', '-01', '01 ', 'gg']) assert.ok(!isHex(value), value);
  });

  test('reads megabytes of text without overflowing the stack', () => {
    assert.ok(isHex('00'.repeat(4_000_000)));
    assert.ok(!isHex(`${'00'.repeat(4_000_000)}0`));
  });
});

describe('isOid', () => {
  test('takes dotted identifiers OpenSSL can encode', () => {
    for (const value of [
      '1.2',
      '1.3.6.1.4.1.311.20.2.3',
      '0.39',
      '1.39',
      '2.999',
      '2.5.4.3',
      '0.9.2342.19200300.100.1.3',
    ]) {
      assert.ok(isOid(value), value);
    }
  });

  test('refuses one arc, leading zeros, empty arcs, a second arc over 39 under 0 and 1, and a first arc over 2', () => {
    for (const value of [
      '1',
      '',
      '1.',
      '.1',
      '1..2',
      '01.2',
      '1.02',
      '1.40',
      '0.40',
      '1.50.3',
      '3.1',
      'a.b',
      '1.2.x',
    ]) {
      assert.ok(!isOid(value), value);
    }
  });

  test('reads an identifier of any length without overflowing the stack', () => {
    assert.ok(isOid(`1${'.2'.repeat(4_000_000)}`));
    assert.ok(!isOid(`1${'.2'.repeat(4_000_000)}.x`));
  });
});

describe('checkText', () => {
  test('takes a non-empty string, Unicode included', () => {
    for (const value of ['x', 'Ünï', 'a😀b', ' ']) checkText(STEP, 'subject[0][0].value', value);
  });

  test('refuses anything but a non-empty string, naming the option', () => {
    for (const value of ['', undefined, null, 1, ['x'], { value: 'x' }]) {
      refuses(() => {
        checkText(STEP, 'subject[0][0].value', value);
      }, /^sign certificate: subject\[0\]\[0\]\.value must be a non-empty string$/);
    }
  });

  test('refuses control characters, line breaks and tabs included', () => {
    for (const value of ['a\nb', 'a\rb', 'a\tb', 'a\u0000b', 'a\u001fb', 'a\u007fb']) {
      refuses(() => {
        checkText(STEP, 'path', value);
      }, /path contains a control character \(such as a line break or tab\); remove it/);
    }
  });

  test('refuses a lone surrogate, which would be written as another character', () => {
    for (const value of ['a\ud800b', '\udc00', 'a\ud83d']) {
      refuses(() => {
        checkText(STEP, 'path', value);
      }, /path isn't well-formed Unicode \(it holds a lone surrogate\)/);
    }
  });
});

describe('isAscii and checkAscii', () => {
  test('takes ASCII, the empty string and control characters included', () => {
    for (const value of ['', 'abc', '\u0000\u007f', 'a@b.example']) {
      assert.ok(isAscii(value), value);
      checkAscii(STEP, 'path', value, 'hint');
    }
  });

  test('refuses anything beyond ASCII with the hint given', () => {
    for (const value of ['é', 'exämple.com', '\u0080', '😀']) {
      assert.ok(!isAscii(value), value);
      refuses(() => {
        checkAscii(STEP, 'names[0].value', value, 'it is an IA5String');
      }, /^sign certificate: names\[0\]\.value must be ASCII: it is an IA5String$/);
    }
  });
});

describe('checkOid', () => {
  test('takes a dotted identifier', () => {
    checkOid(STEP, 'oid', '1.2.3');
  });

  test('refuses anything else, with an example', () => {
    for (const value of ['1.50.3', 'anyPolicy', '', undefined, 1.2]) {
      refuses(() => {
        checkOid(STEP, 'policies[0].oid', value);
      }, /policies\[0\]\.oid must be an object identifier in dotted form, such as 1\.3\.6\.1\.4\.1\.311\.20\.2\.3/);
    }
  });
});

describe('checkFields', () => {
  test('returns a plain object whose fields are all allowed', () => {
    const value = { type: 'dns', value: 'a' };
    assert.equal(checkFields(STEP, 'names[0]', value, ['type', 'value', 'oid']), value);
    const empty = {};
    assert.equal(checkFields(STEP, 'x', empty, []), empty);
  });

  test('refuses a misspelt field, listing the options', () => {
    refuses(
      () => checkFields(STEP, 'options', { days: 30 }, ['subject', 'validity']),
      /^sign certificate: options has no option "days"; the options are subject, validity$/,
    );
    refuses(
      () => checkFields(STEP, 'subject[0][0]', { type: 'commonName', value: 'x', mask: 'ia5' }, ['type', 'value']),
      /subject\[0\]\[0\] has no option "mask"/,
    );
  });

  test('refuses anything but a plain object, whose content Object.keys would not show', () => {
    for (const value of [
      undefined,
      null,
      'x',
      1,
      [],
      new Date(),
      new Map([['challengePassword', 'x']]),
      Object.create(null),
      new (class Options {
        readonly challengePassword = 'x';
      })(),
    ]) {
      refuses(() => checkFields(STEP, 'attributes', value, ['challengePassword']), /attributes must be a plain object/);
    }
  });
});

describe('checkFields names an unknown option safely', () => {
  test('quoted, with control characters escaped', () => {
    refuses(
      () => checkFields(STEP, 'options', { 'a\nb': 1 }, ['c']),
      /^sign certificate: options has no option "a\\nb"; the options are c$/,
    );
  });
});

describe('checkSignal', () => {
  test('takes an AbortSignal, or none', () => {
    checkSignal(STEP, undefined);
    checkSignal(STEP, new AbortController().signal);
    checkSignal(STEP, AbortSignal.abort());
    checkSignal(STEP, AbortSignal.timeout(1000));
  });

  test('refuses anything else before anything runs, and says how to make one', () => {
    const forged = Object.create(AbortSignal.prototype) as AbortSignal;
    const forgedAborted = Object.defineProperty(Object.create(AbortSignal.prototype) as AbortSignal, 'aborted', {
      value: false,
    });
    for (const signal of ['x', null, {}, { aborted: false }, new AbortController(), forged, forgedAborted]) {
      refuses(() => {
        checkSignal(STEP, signal);
      }, /signal must be an AbortSignal \(from an AbortController or AbortSignal\.timeout\); leave it out if the call can't be cancelled/);
    }
  });

  test('refuses a Proxy, whose traps could throw or lie later, and never lets a trap throw through', () => {
    const throwing = new Proxy(
      {},
      {
        getPrototypeOf() {
          throw new Error('secret');
        },
      },
    );
    const wrapped = new Proxy(new AbortController().signal, {});
    for (const signal of [throwing, wrapped]) {
      refuses(() => {
        checkSignal(STEP, signal);
      }, /signal must be an AbortSignal/);
      refuses(() => snapshot(STEP, { signal: signal as AbortSignal }), /signal must be an AbortSignal/);
    }
  });
});

describe('shown and quoted', () => {
  test('show a value as text, and never throw', () => {
    assert.equal(shown('RSA'), 'RSA');
    assert.equal(shown(5), '5');
    assert.equal(shown(1n), '1');
    assert.equal(shown({ toString: null, valueOf: null }), '[object Object]');
    const tagThrows = Object.defineProperty({ toString: null, valueOf: null }, Symbol.toStringTag, {
      get() {
        throw new Error('passphrase is hunter2');
      },
    });
    assert.equal(shown(tagThrows), '[object]');
    const proxy = new Proxy(
      { toString: null, valueOf: null },
      {
        get(target, property, receiver) {
          if (property === Symbol.toStringTag) throw new Error('passphrase is hunter2');
          return Reflect.get(target, property, receiver) as unknown;
        },
      },
    );
    assert.equal(shown(proxy), '[object]');
    const cycle: Record<string, unknown> = {};
    cycle.self = cycle;
    assert.equal(shown(cycle), '[object Object]');
  });

  test("never quote a function's source or a symbol's description, either of which can hold a secret", () => {
    assert.equal(
      shown(() => 'my secret passphrase'),
      '[function]',
    );
    assert.equal(shown(Symbol('my secret')), '[symbol]');
    assert.equal(shown(Object(Symbol('my secret'))), '[symbol]');
    assert.equal(shown([() => 'my secret passphrase', 'a', [Symbol('my secret')]]), '[function],a,[symbol]');
    const cyclic: unknown[] = ['a'];
    cyclic.push(cyclic);
    assert.equal(shown(cyclic), String(['a', []]));
  });

  test('cut a long value, and escape control characters so a refusal cannot forge lines in a log', () => {
    assert.equal(shown('a'.repeat(MAX_SHOWN + 50)), `${'a'.repeat(MAX_SHOWN)}…`);
    assert.equal(shown(Array(100_000).fill('x')).length, MAX_SHOWN + 1);
    assert.equal(shown('a\nb\r\0\u001b[31m\u0085\u2028'), 'a\\u000ab\\u000d\\u0000\\u001b[31m\\u0085\\u2028');
    assert.equal(quoted('a\nb'), '"a\\nb"');
    assert.equal(quoted('a\u2028'), '"a\\u2028"');
    assert.equal(quoted('x'.repeat(200)), `"${'x'.repeat(MAX_SHOWN)}…"`);
    assert.equal(quoted(1n), '1');
    assert.equal(quoted({ passphrase: 'hunter2' }), '[object Object]');
  });
});

describe('snapshot', () => {
  interface Options {
    subject?: unknown;
    algorithm?: unknown;
    signal?: AbortSignal;
  }

  test('returns a copy read once, so later changes by the caller are not seen', () => {
    const subject = [[{ type: 'commonName', value: 'x' }]];
    const options: Options = { subject };
    const copy = snapshot(STEP, options);
    assert.deepEqual(copy, { subject: [[{ type: 'commonName', value: 'x' }]] });
    assert.notEqual(copy, options);
    assert.notEqual(copy.subject, subject);
    subject[0]![0]!.value = 'changed';
    assert.deepEqual(copy.subject, [[{ type: 'commonName', value: 'x' }]]);
  });

  test('reads each getter once', () => {
    let reads = 0;
    const options = {
      get algorithm() {
        reads++;
        return 'ED25519';
      },
    };
    const copy = snapshot(STEP, options as Options);
    assert.equal(reads, 1);
    assert.deepEqual(copy, { algorithm: 'ED25519' });
  });

  test('passes the AbortSignal through as it is, and leaves it out when none is given', () => {
    const signal = new AbortController().signal;
    const copy = snapshot<Options>(STEP, { subject: [], signal });
    assert.equal(copy.signal, signal);
    assert.ok(!('signal' in snapshot<Options>(STEP, { subject: [] })));
    assert.ok(!('signal' in snapshot<Options>(STEP, { subject: [], signal: undefined })));
  });

  test('refuses a signal that is not an AbortSignal', () => {
    refuses(() => snapshot<Options>(STEP, { signal: 'x' as unknown as AbortSignal }), /signal must be an AbortSignal/);
  });

  test('refuses options that are not an object', () => {
    for (const options of [undefined, null, 'x', 1, [], [{ subject: [] }]]) {
      refuses(() => snapshot(STEP, options as unknown as Options), /^sign certificate: options must be an object$/);
    }
  });

  test('refuses options whose getter throws, without keeping what it threw', () => {
    const boom = new Error('boom');
    const options = {
      get algorithm(): never {
        throw boom;
      },
    };
    const refusal = refuses(
      () => snapshot(STEP, options as Options),
      /options must be plain data \(strings, numbers, lists and objects\)/,
    );
    assert.ok(!('cause' in refusal));
  });

  test('refuses options that are not plain data, such as functions', () => {
    const subject = [[{ type: 'commonName', value: 'x', toJSON: () => ({}) }]];
    refuses(() => snapshot<Options>(STEP, { subject }), /plain data/);
    refuses(() => snapshot<Options>(STEP, { subject: Symbol('x') }), /plain data/);
  });

  test("never keeps the clone error, which quotes the value it couldn't copy", () => {
    for (const subject of [() => 'my secret passphrase', Symbol('my secret passphrase')]) {
      const refusal = refuses(() => snapshot<Options>(STEP, { subject }), /plain data/);
      assert.ok(!('cause' in refusal));
      assert.ok(!refusal.message.includes('secret'));
    }
  });

  test('refuses a list with a hole, wherever it is, naming the list', () => {
    const hole = <T>(item: T): T[] => Object.assign([] as T[], { 1: item });
    refuses(
      () => snapshot<Options>(STEP, { subject: hole([{ type: 'title', value: 'x' }]) }),
      /^sign certificate: subject is a list with a missing item$/,
    );
    refuses(
      () => snapshot<Options>(STEP, { subject: [hole({ type: 'title', value: 'x' })] }),
      /subject\[0\] is a list with a missing item/,
    );
    refuses(
      () =>
        snapshot<Options>(STEP, {
          algorithm: { extensions: [{ name: 'subjectAltName', names: hole({ type: 'dns', value: 'a' }) }] },
        }),
      /algorithm\.extensions\[0\]\.names is a list with a missing item/,
    );
    // eslint-disable-next-line no-sparse-arrays
    refuses(() => snapshot<Options>(STEP, { subject: [, 'a'] }), /subject is a list with a missing item/);
  });

  test('leaves out properties given as undefined, at every depth', () => {
    const options = {
      algorithm: undefined,
      subject: [[{ type: 'commonName', value: 'a', der: undefined }]],
      extensions: [
        { oid: undefined, qualifiers: [{ cps: undefined, userNotice: { explicitText: 'a', encoding: undefined } }] },
      ],
      other: { nothing: undefined },
    };
    const copy = snapshot(STEP, options as Options);
    // deepStrictEqual tells a property given as undefined from one that isn't there
    assert.deepEqual(copy, {
      subject: [[{ type: 'commonName', value: 'a' }]],
      extensions: [{ qualifiers: [{ userNotice: { explicitText: 'a' } }] }],
      other: {},
    });
    assert.ok('algorithm' in options && 'der' in options.subject[0]![0]!, "the caller's options stay as they were");
  });

  test('leaves out what a getter gives as undefined, and an object listed twice once', () => {
    const shared = {
      type: 'title',
      get der() {
        return undefined;
      },
    };
    const { subject } = snapshot<Options>(STEP, { subject: [shared, shared] }) as { subject: object[] };
    assert.deepEqual(subject, [{ type: 'title' }, { type: 'title' }]);
    assert.equal(subject[0], subject[1]);
  });

  test('keeps an item of a list given as undefined, and null, for the checks to refuse', () => {
    const item = { names: [undefined, null], value: null };
    assert.deepEqual(snapshot<Options>(STEP, { subject: item }).subject, item);
  });

  test('leaves out an own __proto__ given as undefined, and keeps any other for the checks to refuse', () => {
    const own = (value: unknown) => Object.defineProperty({ type: 'title' }, '__proto__', { value, enumerable: true });
    const { subject } = snapshot<Options>(STEP, { subject: own(undefined) }) as { subject: object };
    assert.deepEqual(Object.keys(subject), ['type']);
    assert.equal(Object.getPrototypeOf(subject), Object.prototype);
    const kept = snapshot<Options>(STEP, { subject: own({ value: 'x' }) }).subject as object;
    assert.deepEqual(Object.keys(kept), ['type', '__proto__']);
    assert.equal(Object.getPrototypeOf(kept), Object.prototype);
  });

  test('goes as deep as the copy does, and refuses what is too deep to copy', () => {
    const nested = (depth: number) => {
      let value: Record<string, unknown> = { der: undefined };
      for (let i = 1; i < depth; i++) value = { in: value, der: undefined };
      return value;
    };
    let levels = 0;
    let at = snapshot<Options>(STEP, { subject: nested(1000) }).subject as Record<string, unknown> | undefined;
    for (; at !== undefined; at = at.in as Record<string, unknown> | undefined) {
      assert.ok(!('der' in at));
      levels++;
    }
    assert.equal(levels, 1000);
    refuses(() => snapshot<Options>(STEP, { subject: nested(1_000_000) }), /plain data/);
  });

  test('takes lists without holes, byte arrays and the same object twice', () => {
    const shared = { type: 'title', value: 'x' };
    const copy = snapshot<Options>(STEP, { subject: [[shared], [shared]], algorithm: new Uint8Array(3) });
    assert.deepEqual(copy.subject, [[shared], [shared]]);
    assert.deepEqual(copy.algorithm, new Uint8Array(3));
    assert.deepEqual(snapshot<Options>(STEP, { subject: [undefined, null] }).subject, [undefined, null]);
  });
});

describe('checkChoice', () => {
  const choices = ['recommended', 'asGiven'] as const;

  test('returns the choice given, or the fallback when it is left out', () => {
    assert.equal(checkChoice(STEP, 'ordering', 'asGiven', choices, 'recommended'), 'asGiven');
    assert.equal(checkChoice(STEP, 'ordering', 'recommended', choices, 'recommended'), 'recommended');
    assert.equal(checkChoice(STEP, 'ordering', undefined, choices, 'recommended'), 'recommended');
  });

  test('refuses anything else, listing the choices', () => {
    for (const value of ['sorted', '', null, 1, 'toString', 'ASGIVEN']) {
      refuses(
        () => checkChoice(STEP, 'ordering', value, choices, 'recommended'),
        /^sign certificate: ordering must be recommended or asGiven$/,
      );
    }
  });
});

describe('isTime', () => {
  test('takes real moments with four-digit years, from year 0 to 9999', () => {
    for (const value of [
      '20261217180000Z',
      '20491231235959Z',
      '20500101000000Z',
      '99991231235959Z',
      '00010101000000Z',
      '00500101000000Z',
      '00991231235959Z',
      '20240229000000Z',
      '20000229000000Z',
      '19960229120000Z',
      '00040229000000Z',
    ]) {
      assert.ok(isTime(value, 4), value);
    }
  });

  test('takes real moments with two-digit years, reading 50 to 99 as 19xx and 00 to 49 as 20xx', () => {
    for (const value of ['261207120000Z', '491231235959Z', '500101000000Z', '991231235959Z', '000229000000Z']) {
      assert.ok(isTime(value, 2), value);
    }
    // leap days: 96 is 1996, 24 is 2024; 97 (1997) and 25 (2025) have none
    assert.ok(isTime('960229000000Z', 2));
    assert.ok(isTime('240229000000Z', 2));
    assert.ok(!isTime('970229000000Z', 2));
    assert.ok(!isTime('250229000000Z', 2));
  });

  test('refuses days, months and times that do not exist, and leap days outside leap years', () => {
    for (const value of [
      '20270230000000Z',
      '20270229000000Z',
      '21000229000000Z',
      '19000229000000Z',
      '20271301000000Z',
      '20270001000000Z',
      '20270100000000Z',
      '20271217240000Z',
      '20271217236000Z',
      '20271217235960Z',
      '20270431000000Z',
    ]) {
      assert.ok(!isTime(value, 4), value);
    }
    assert.ok(!isTime('269999999999Z', 2));
  });

  test('refuses other forms and the wrong number of year digits', () => {
    for (const value of [
      '20261217180000',
      '2026121718000Z',
      '202612171800000Z',
      '2026-12-17T18:00:00Z',
      '20261217180000z',
      '20261217180000.5Z',
      ' 20261217180000Z',
      '',
    ]) {
      assert.ok(!isTime(value, 4), value);
    }
    assert.ok(!isTime('261207120000Z', 4));
    assert.ok(!isTime('20261207120000Z', 2));
  });
});
