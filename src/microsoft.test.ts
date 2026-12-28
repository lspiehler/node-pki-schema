import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { checkExtension } from './extensions.ts';

const check = (extension: object) => () => checkExtension('sign certificate', 'extensions[0]', extension);

function refuses(extension: object, message: string): void {
  assert.throws(
    check(extension),
    (error: unknown) => error instanceof Refusal && error.message === `sign certificate: extensions[0]${message}`,
  );
}

describe('microsoftTemplateInformation', () => {
  const name = 'microsoftTemplateInformation';

  test('takes an identifier alone, with a major version, and with both versions', () => {
    for (const versions of [{}, { majorVersion: 0 }, { majorVersion: 0xffffffff, minorVersion: 0xffffffff }]) {
      assert.equal(check({ name, template: '1.3.6.1.4.1.311.21.8.1', ...versions })(), '1.3.6.1.4.1.311.21.7');
    }
  });

  test('refuses anything else', () => {
    refuses({ name }, '.template must be an object identifier in dotted form, such as 1.3.6.1.4.1.311.20.2.3');
    for (const majorVersion of [-1, 1.5, 0x100000000, '1', null]) {
      refuses({ name, template: '1.2.3', majorVersion }, '.majorVersion must be a whole number from 0 to 4294967295');
    }
    refuses(
      { name, template: '1.2.3', majorVersion: 1, minorVersion: -1 },
      '.minorVersion must be a whole number from 0 to 4294967295',
    );
    refuses({ name, template: '1.2.3', minorVersion: 1 }, '.minorVersion needs a majorVersion');
  });
});

describe('microsoftTemplateName', () => {
  const name = 'microsoftTemplateName';

  test('takes a name as a BMPString, the default, or a UTF8String', () => {
    for (const given of [
      { templateName: 'Machine' },
      { templateName: 'Zertifikat für é', encoding: 'bmp' },
      { templateName: '😀', encoding: 'utf8' },
    ]) {
      assert.equal(check({ name, ...given })(), '1.3.6.1.4.1.311.20.2');
    }
  });

  test('refuses anything else', () => {
    refuses({ name, templateName: '' }, '.templateName must be a non-empty string');
    refuses({ name, templateName: 'x', encoding: 'printable' }, '.encoding must be bmp or utf8');
    refuses(
      { name, templateName: '😀' },
      ".templateName has a character beyond U+FFFF, which a BMPString can't hold; use encoding utf8",
    );
  });
});

describe('microsoftApplicationPolicies', () => {
  test('is checked as certificate policies', () => {
    const name = 'microsoftApplicationPolicies';
    assert.equal(check({ name, policies: [{ oid: '1.3.6.1.5.5.7.3.1' }] })(), '1.3.6.1.4.1.311.21.10');
    refuses(
      { name, policies: [{ oid: 'serverAuth' }] },
      '.policies[0].oid must be an object identifier in dotted form, such as 1.3.6.1.4.1.311.20.2.3',
    );
    refuses(
      { name, policies: [{ oid: '1.2.3' }, { oid: '1.2.3' }] },
      '.policies[1].oid 1.2.3 is listed twice (RFC 5280 4.2.1.4)',
    );
  });
});

describe('microsoftSid', () => {
  const name = 'microsoftSid';

  test('takes a security identifier as Windows writes it', () => {
    for (const sid of [
      'S-1-5-18',
      'S-1-5-21-1004336348-1177238915-682003330-512',
      'S-1-281474976710655-0',
      `S-1-5${'-4294967295'.repeat(15)}`,
    ]) {
      assert.equal(check({ name, sid })(), '1.3.6.1.4.1.311.25.2', sid);
    }
  });

  test('refuses anything else', () => {
    for (const sid of [
      undefined,
      5,
      '',
      'S-1-5',
      's-1-5-18',
      'S-2-5-18',
      'S-1-05-18',
      'S-1-5-018',
      'S-1-5-4294967296',
      'S-1-281474976710656-0',
      `S-1-5${'-1'.repeat(16)}`,
      'S-1-5-18\n',
      ' S-1-5-18',
    ]) {
      refuses(
        { name, sid },
        '.sid must be a security identifier as Windows writes it, such as S-1-5-21-1004336348-1177238915-682003330-512',
      );
    }
  });
});

test('ocspNoCheck has no field of its own', () => {
  assert.equal(check({ name: 'ocspNoCheck', critical: false })(), '1.3.6.1.5.5.7.48.1.5');
  refuses({ name: 'ocspNoCheck', value: true }, ' has no option "value"; the options are name, critical');
});
