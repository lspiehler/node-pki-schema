import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { MAX_DISPLAY_TEXT, checkPolicies } from './policies.ts';

const STEP = 'sign certificate';

function check(policies: unknown): void {
  checkPolicies(STEP, 'policies', policies);
}

function refuses(policies: unknown, message: RegExp): void {
  let caught: unknown;
  try {
    check(policies);
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Refusal, `expected a refusal matching ${String(message)}, got ${String(caught)}`);
  assert.equal(caught.code, 'INVALID_OPTION');
  assert.equal(caught.step, STEP);
  assert.match(caught.message, message);
}

/** One policy with one user notice */
const notice = (userNotice: unknown) => [{ oid: '1.2.3.4', qualifiers: [{ userNotice }] }];

describe('checkPolicies', () => {
  test('takes policies with qualifiers in any combination', () => {
    check([
      { oid: '2.5.29.32.0' },
      {
        oid: '1.2.3.4',
        qualifiers: [
          { userNotice: { explicitText: 'BMP:Grüße $x "y"', organization: 'Org, Inc.', noticeNumbers: [1, 200] } },
          { cps: 'https://cps.example.com/a,b?c=$d#e' },
          { userNotice: { explicitText: 'UTF8:plain', encoding: 'visible' } },
          { userNotice: { explicitText: 'text', encoding: 'utf8' } },
          { userNotice: { organization: 'Only' } },
          { userNotice: { organization: 'Zero', noticeNumbers: [0, Number.MAX_SAFE_INTEGER] } },
        ],
      },
    ]);
  });

  test('refuses an empty or missing list, and identifiers that are not dotted or are listed twice', () => {
    for (const policies of [[], undefined, '1.2.3', { oid: '1.2.3' }]) {
      refuses(
        policies,
        /^sign certificate: policies must be a non-empty list, such as \[\{ oid: '2\.23\.140\.1\.2\.1' \}\]$/,
      );
    }
    refuses([{ oid: 'anyPolicy' }], /policies\[0\]\.oid must be an object identifier/);
    refuses([{}], /policies\[0\]\.oid must be an object identifier/);
    refuses([{ oid: '1.2.3' }, { oid: '1.2.3' }], /policies\[1\]\.oid 1\.2\.3 is listed twice \(RFC 5280 4\.2\.1\.4\)/);
    refuses([{ oid: '1.2.3', cps: 'x' }], /policies\[0\] has no option "cps"; the options are oid, qualifiers/);
    refuses(['1.2.3'], /policies\[0\] must be a plain object/);
  });

  test('refuses qualifiers that are empty, or not exactly one of cps and userNotice', () => {
    refuses([{ oid: '1.2.3', qualifiers: [] }], /policies\[0\]\.qualifiers must be a non-empty list, or left out/);
    refuses([{ oid: '1.2.3', qualifiers: 'x' }], /qualifiers must be a non-empty list/);
    refuses([{ oid: '1.2.3', qualifiers: [{}] }], /policies\[0\]\.qualifiers\[0\] must have either cps or userNotice/);
    refuses([{ oid: '1.2.3', qualifiers: [{ cps: 'a', userNotice: {} }] }], /either cps or/);
    refuses([{ oid: '1.2.3', qualifiers: [{ url: 'a' }] }], /qualifiers\[0\] has no option "url"/);
  });

  test('refuses a list with a missing item', () => {
    for (const policies of [new Array(2), [{ oid: '1.2.3' }, ...new Array<undefined>(1)]]) {
      assert.throws(() => {
        checkPolicies(STEP, 'policies', policies);
      }, Refusal);
    }
    assert.throws(() => {
      checkPolicies(STEP, 'policies', [{ oid: '1.2.3', qualifiers: new Array(1) }]);
    }, /policies\[0\]\.qualifiers\[0\]/);
  });

  test('refuses a CPS that is empty, has control characters or is not ASCII', () => {
    refuses([{ oid: '1.2.3', qualifiers: [{ cps: 'é' }] }], /qualifiers\[0\]\.cps must be ASCII: it is an IA5String/);
    refuses([{ oid: '1.2.3', qualifiers: [{ cps: '' }] }], /qualifiers\[0\]\.cps must be a non-empty string/);
    refuses([{ oid: '1.2.3', qualifiers: [{ cps: 'a\nb' }] }], /cps contains a control character/);
  });

  test('a user notice needs a text, an organization or both', () => {
    refuses(notice({}), /qualifiers\[0\]\.userNotice must have an explicitText, an organization, or both/);
    refuses(notice({ noticeNumbers: [1] }), /an explicitText, an organization, or both/);
    refuses(notice({ text: 'x' }), /userNotice has no option "text"/);
    refuses(notice('x'), /userNotice must be a plain object/);
  });

  test(`limits explicitText and organization to ${MAX_DISPLAY_TEXT} characters, counted as characters`, () => {
    assert.equal(MAX_DISPLAY_TEXT, 200);
    check(notice({ explicitText: 'x'.repeat(200) }));
    // 200 characters beyond U+FFFF are 400 UTF-16 units
    check(notice({ explicitText: '😀'.repeat(200) }));
    refuses(
      notice({ explicitText: 'x'.repeat(201) }),
      /userNotice\.explicitText is 201 characters; RFC 5280 4\.2\.1\.4 allows at most 200/,
    );
    refuses(notice({ organization: 'x'.repeat(201) }), /userNotice\.organization is 201 characters/);
    refuses(notice({ explicitText: '' }), /explicitText must be a non-empty string/);
    refuses(notice({ explicitText: 'a\tb' }), /explicitText contains a control character/);
    refuses(notice({ explicitText: 'a\ud800b' }), /explicitText isn't well-formed Unicode/);
  });

  test('refuses an encoding that is unknown, cannot hold the text, or has no text', () => {
    refuses(notice({ explicitText: 'é', encoding: 'visible' }), /explicitText must be ASCII: its encoding is visible/);
    refuses(notice({ explicitText: 'x', encoding: 'ia5' }), /userNotice\.encoding must be utf8 or visible or bmp/);
    refuses(
      notice({ explicitText: 'a😀', encoding: 'bmp' }),
      /explicitText has a character beyond U\+FFFF, which a BMPString can't hold; use encoding utf8/,
    );
    checkPolicies(STEP, 'policies', [
      { oid: '1.2.3', qualifiers: [{ userNotice: { explicitText: 'é\uffff', encoding: 'bmp' } }] },
    ]);
    refuses(
      notice({ organization: 'O', encoding: 'visible' }),
      /userNotice\.encoding applies to explicitText; leave it out without one/,
    );
    refuses(notice({ organization: 'O', encoding: 'utf8' }), /encoding applies to explicitText/);
    check(notice({ explicitText: 'é', encoding: 'utf8' }));
  });

  test('refuses an organization that is not ASCII', () => {
    refuses(notice({ organization: 'é' }), /userNotice\.organization must be ASCII: it is an IA5String/);
  });

  test('notice numbers need an organization, and are whole numbers of 0 or more', () => {
    refuses(notice({ explicitText: 'x', noticeNumbers: [1] }), /userNotice\.noticeNumbers needs an organization/);
    for (const noticeNumbers of [[], [1.5], [-1], ['1'], '1', [2 ** 53], [null]]) {
      refuses(
        notice({ organization: 'O', noticeNumbers }),
        /userNotice\.noticeNumbers must be a non-empty list of whole numbers of 0 or more, or left out/,
      );
    }
  });
});
