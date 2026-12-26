import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Refusal } from './errors.ts';
import { GENERAL_NAME_TYPES, OTHER_NAME_KINDS, checkGeneralName, checkGeneralNames } from './names.ts';

const STEP = 'create CSR';
const PATH = 'extensions[0].names';

/** Runs `run`, which must throw a Refusal for STEP whose message matches `message` */
function refuses(run: () => unknown, message: RegExp, step = STEP): Refusal {
  try {
    run();
  } catch (error) {
    assert.ok(error instanceof Refusal, String(error));
    assert.equal(error.code, 'INVALID_OPTION');
    assert.equal(error.step, step);
    assert.equal(error.message, `${step}: ${error.reason}`);
    assert.match(error.message, message);
    return error;
  }
  return assert.fail(`expected a refusal matching ${String(message)}`);
}

const takes = (...names: unknown[]) => {
  checkGeneralNames(STEP, PATH, names);
};
const refusesNames = (names: unknown[], message: RegExp) =>
  refuses(() => {
    checkGeneralNames(STEP, PATH, names);
  }, message);
const other = (value: unknown, oid = '1.2.3') => ({ type: 'otherName', oid, value });

describe('checkGeneralNames', () => {
  test('takes a non-empty list of names of every type', () => {
    takes(
      { type: 'dns', value: 'host01.example.com' },
      { type: 'dns', value: 'xn--exmple-cua.com' },
      { type: 'dns', value: '*.example.com' },
      { type: 'ip', value: '192.0.2.1' },
      { type: 'ip', value: '2001:db8::1' },
      { type: 'ip', value: '::ffff:192.0.2.1' },
      { type: 'email', value: 'user@example.com' },
      { type: 'uri', value: 'https://example.com/a' },
      { type: 'registeredId', value: '1.2.3.4' },
      { type: 'dirName', value: [[{ type: 'commonName', value: 'x' }]] },
      other({ utf8: 'user@example.com' }, '1.3.6.1.4.1.311.20.2.3'),
    );
  });

  test('refuses anything but a non-empty list, with an example', () => {
    for (const names of [[], undefined, null, 'host01.example.com', { type: 'dns', value: 'a' }]) {
      refuses(() => {
        checkGeneralNames(STEP, PATH, names);
      }, /^create CSR: extensions\[0\]\.names must be a non-empty list of names, such as \[\{ type: 'dns', value: 'host01\.example\.com' \}\]$/);
    }
  });

  test('names the place of the refused name', () => {
    refusesNames(
      [
        { type: 'dns', value: 'a' },
        { type: 'ip', value: 'x' },
      ],
      /^create CSR: extensions\[0\]\.names\[1\]\.value must be an IPv4 or IPv6 address/,
    );
  });
});

describe('checkGeneralName', () => {
  test('refuses a name that is not a plain object, or has a field of another name', () => {
    for (const name of [undefined, null, 'dns:a', ['dns', 'a'], new Date()]) {
      refusesNames([name], /names\[0\] must be a plain object/);
    }
    refusesNames(
      [{ type: 'dns', value: 'a.example.com', critical: true }],
      /^create CSR: extensions\[0\]\.names\[0\] has no option "critical"; the options are type, oid, value$/,
    );
  });

  test('refuses an oid on any name but otherName', () => {
    for (const type of GENERAL_NAME_TYPES.filter((each) => each !== 'otherName' && each !== 'raw')) {
      refusesNames(
        [{ type, value: 'a.example.com', oid: '1.2.3' }],
        /^create CSR: extensions\[0\]\.names\[0\] has no option "oid"; only otherName names take one$/,
      );
    }
  });

  test('refuses a type it does not know, listing the types', () => {
    for (const type of ['DNS', 'URI', 'x400Address', 'ediPartyName', undefined, 1, 'toString']) {
      refusesNames(
        [{ type, value: 'a' }],
        /names\[0\]\.type .* isn't a name type; use dns, ip, email, uri, registeredId, dirName, otherName, raw$/,
      );
    }
    refusesNames([{ type: 'DNS', value: 'a' }], /\.type "DNS" isn't/);
  });

  test('refuses dns, email and uri values that are empty, not text or not ASCII', () => {
    for (const type of ['dns', 'email', 'uri']) {
      refusesNames([{ type, value: '' }], /names\[0\]\.value must be a non-empty string/);
      refusesNames([{ type, value: 1 }], /names\[0\]\.value must be a non-empty string/);
      refusesNames([{ type, value: 'a\nb' }], /control character/);
      refusesNames([{ type, value: 'a\ud800b' }], /lone surrogate/);
    }
    refusesNames(
      [{ type: 'dns', value: 'exämple.com' }],
      /^create CSR: extensions\[0\]\.names\[0\]\.value must be ASCII: write an internationalized domain name in its xn-- \(punycode\) form$/,
    );
    refusesNames([{ type: 'email', value: 'ü@example.com' }], /names\[0\]\.value must be ASCII: it is an IA5String$/);
    refusesNames(
      [{ type: 'uri', value: 'https://exämple.com' }],
      /names\[0\]\.value must be ASCII: it is an IA5String$/,
    );
  });

  test("takes the emails 'copy' and 'move', which are keywords only in a subjectAltName", () => {
    takes({ type: 'email', value: 'copy' }, { type: 'email', value: 'move' });
  });

  test('refuses an IP address that is not one, or that has a zone ID', () => {
    for (const value of ['300.1.1.1', 'fe80::1%eth0', '192.0.2.1/24', '192.0.2', 'example.com', '', 1, undefined]) {
      refusesNames(
        [{ type: 'ip', value }],
        /^create CSR: extensions\[0\]\.names\[0\]\.value must be an IPv4 or IPv6 address, such as 192\.0\.2\.1 or 2001:db8::1$/,
      );
    }
  });

  test('refuses a registeredId that is not an object identifier', () => {
    for (const value of ['1.50.3', 'anyPolicy', '', undefined]) {
      refusesNames([{ type: 'registeredId', value }], /names\[0\]\.value must be an object identifier in dotted form/);
    }
  });

  test('refuses a dirName that is not a subject, or that is empty', () => {
    refusesNames(
      [{ type: 'dirName', value: [] }],
      /^create CSR: extensions\[0\]\.names\[0\]\.value must hold at least one RDN$/,
    );
    refusesNames([{ type: 'dirName', value: 'CN=x' }], /names\[0\]\.value must be a list of RDNs/);
    refusesNames(
      [{ type: 'dirName', value: [[{ type: 'cn', value: 'x' }]] }],
      /names\[0\]\.value\[0\]\[0\]\.type "cn" isn't a known subject type/,
    );
    refusesNames(
      [{ type: 'dirName', value: [[{ type: 'commonName', value: 'a'.repeat(65) }]] }],
      /names\[0\]\.value\[0\]\[0\]\.value is 65 characters; commonName allows at most 64/,
    );
  });
});

describe('checkGeneralName: otherName', () => {
  test('takes every kind of content', () => {
    takes(
      other({ utf8: 'Ünï' }),
      other({ ia5: 'a@b' }),
      other({ printable: "A1 '()+,-./:=?" }),
      other({ bmp: 'Ünï' }),
      other({ octetString: '0102ff' }),
      other({ utcTime: '261207120000Z' }),
      other({ utcTime: '991231235959Z' }),
      other({ generalizedTime: '20261207120000Z' }),
      other({ generalizedTime: '00500101000000Z' }),
      other({ permanentIdentifier: {} }, '1.3.6.1.5.5.7.8.3'),
      other({ permanentIdentifier: { identifierValue: 'id-1' } }, '1.3.6.1.5.5.7.8.3'),
      other({ permanentIdentifier: { assigner: '1.2.3.4' } }, '1.3.6.1.5.5.7.8.3'),
      other({ permanentIdentifier: { identifierValue: 'id-1', assigner: '1.2.3.4' } }, '1.3.6.1.5.5.7.8.3'),
    );
  });

  test('refuses an oid that is missing or not an object identifier', () => {
    refusesNames(
      [{ type: 'otherName', value: { utf8: 'a' } }],
      /^create CSR: extensions\[0\]\.names\[0\]\.oid must be an object identifier in dotted form/,
    );
    refusesNames([other({ utf8: 'a' }, '1.50')], /names\[0\]\.oid must be an object identifier/);
  });

  test('refuses content that is not one known kind, with an example', () => {
    for (const value of [
      undefined,
      null,
      'a',
      [],
      [{ utf8: 'a' }],
      {},
      { utf8: 'a', ia5: 'a' },
      { utf16: 'a' },
      { toString: 'a' },
      new Date(),
      new Map([['utf8', 'a']]),
    ]) {
      refusesNames(
        [other(value)],
        new RegExp(
          `^create CSR: extensions\\[0\\]\\.names\\[0\\]\\.value must be an object with one of ${OTHER_NAME_KINDS.join(', ')}, such as \\{ utf8: 'user@example\\.com' \\}$`,
        ),
      );
    }
  });

  test('refuses utf8, ia5 and bmp content that is empty or not text', () => {
    for (const kind of ['utf8', 'ia5', 'bmp']) {
      refusesNames([other({ [kind]: '' })], new RegExp(`names\\[0\\]\\.value\\.${kind} must be a non-empty string`));
      refusesNames([other({ [kind]: 1 })], new RegExp(`value\\.${kind} must be a non-empty string`));
      refusesNames([other({ [kind]: 'a\tb' })], /control character/);
    }
  });

  test('refuses ia5 content beyond ASCII', () => {
    refusesNames([other({ ia5: 'é' })], /names\[0\]\.value\.ia5 must be ASCII: it is an IA5String$/);
  });

  test("refuses printable content a PrintableString can't hold, or none", () => {
    for (const printable of ['a@b', 'a_b', 'é', '', 1]) {
      refusesNames(
        [other({ printable })],
        /names\[0\]\.value\.printable must be a non-empty PrintableString: letters, digits, space and ' \( \) \+ , - \. \/ : = \?$/,
      );
    }
  });

  test('refuses bmp content beyond U+FFFF', () => {
    refusesNames(
      [other({ bmp: 'a😀b' })],
      /names\[0\]\.value\.bmp has a character beyond U\+FFFF, which a BMPString can't hold; use utf8 instead$/,
    );
    takes(other({ bmp: '\uffff\u00e9' }));
  });

  test('refuses an octetString that is not hex in whole bytes', () => {
    for (const octetString of ['', '0', 'abc', 'xy', '0x01', 1, `${'00'.repeat(4_000_000)}0`]) {
      refusesNames(
        [other({ octetString })],
        /names\[0\]\.value\.octetString must be hex with an even number of digits, such as 0102$/,
      );
    }
  });

  test('refuses times that are not real or not in the form of their kind', () => {
    for (const utcTime of ['269999999999Z', '20261207120000Z', '260230000000Z', '261207120000', 1]) {
      refusesNames(
        [other({ utcTime })],
        /names\[0\]\.value\.utcTime must be a real UTC time as YYMMDDHHMMSSZ, such as 261207120000Z$/,
      );
    }
    for (const generalizedTime of ['261207120000Z', '20270229000000Z', '2026-12-07T12:00:00Z', undefined]) {
      refusesNames(
        [other({ generalizedTime })],
        /names\[0\]\.value\.generalizedTime must be a real UTC time as YYYYMMDDHHMMSSZ, such as 20261207120000Z$/,
      );
    }
  });

  test('refuses a permanentIdentifier under another oid: it is the value shape of 1.3.6.1.5.5.7.8.3 alone', () => {
    refusesNames(
      [other({ permanentIdentifier: {} })],
      /^create CSR: extensions\[0\]\.names\[0\]\.value\.permanentIdentifier is the value of otherName 1\.3\.6\.1\.5\.5\.7\.8\.3 \(RFC 4043\), not of 1\.2\.3; use oid 1\.3\.6\.1\.5\.5\.7\.8\.3, or give the value as der$/,
    );
  });

  test('refuses a permanentIdentifier with a field of another name, or fields that are not right', () => {
    refusesNames(
      [other({ permanentIdentifier: { identifierValue: 'a', assigned: '1.2.3' } }, '1.3.6.1.5.5.7.8.3')],
      /names\[0\]\.value\.permanentIdentifier has no option "assigned"; the options are identifierValue, assigner$/,
    );
    refusesNames(
      [other({ permanentIdentifier: 'a' }, '1.3.6.1.5.5.7.8.3')],
      /names\[0\]\.value\.permanentIdentifier must be a plain object/,
    );
    refusesNames(
      [other({ permanentIdentifier: { identifierValue: '' } }, '1.3.6.1.5.5.7.8.3')],
      /names\[0\]\.value\.permanentIdentifier\.identifierValue must be a non-empty string/,
    );
    refusesNames(
      [other({ permanentIdentifier: { assigner: 'x' } }, '1.3.6.1.5.5.7.8.3')],
      /names\[0\]\.value\.permanentIdentifier\.assigner must be an object identifier/,
    );
  });
});

describe('checkGeneralName on its own', () => {
  test('checks one name under the path given', () => {
    checkGeneralName(STEP, 'location', { type: 'uri', value: 'http://ocsp.example.com' });
    refuses(() => {
      checkGeneralName(STEP, 'access[0].location', { type: 'ip', value: 'x' });
    }, /^create CSR: access\[0\]\.location\.value must be an IPv4 or IPv6 address/);
  });
});

describe('checkGeneralName: raw names and der values', () => {
  test('takes a whole name of each form, by its context tag', () => {
    takes(
      // x400Address [3] and ediPartyName [5], which have no shape
      { type: 'raw', der: 'a3083006310430020c00' },
      { type: 'raw', der: 'a506a1040c026162' },
      // a dNSName signing would refuse as text
      { type: 'raw', der: '8203c3a961' },
      { type: 'raw', der: '820b6578616d706c652e636f6d' },
      { type: 'raw', der: '870401020304' },
      { type: 'raw', der: '88032a0304' },
      { type: 'raw', der: 'a00a06032a0304a0030c0161' },
      { type: 'raw', der: 'a400' },
      { type: 'raw', der: '8100' },
      { type: 'raw', der: '8600' },
    );
  });

  test('refuses a raw name that is not one whole name', () => {
    for (const der of ['', '8204616263', '82026162' + '00', '0400' + '00', '8281' + '0161']) {
      refusesNames(
        [{ type: 'raw', der }],
        /^create CSR: extensions\[0\]\.names\[0\]\.der must be one DER element in hex with a minimal tag and length \(the whole name, its tag included\), such as 820b6578616d706c652e636f6d$/,
      );
    }
    for (const der of [undefined, 'zz']) {
      refusesNames(
        [{ type: 'raw', der }],
        /^create CSR: extensions\[0\]\.names\[0\]\.der must be hex in whole bytes: one DER element \(the whole name, its tag included\), such as 820b6578616d706c652e636f6d$/,
      );
    }
    refusesNames(
      [{ type: 'raw', der: '8100', value: 'a' }],
      /^create CSR: extensions\[0\]\.names\[0\] has no option "value"; the options are type, der$/,
    );
  });

  test('refuses a raw name whose tag is not a name form, the constructed bit included', () => {
    // each form with the other constructed bit, a universal tag, and [9]
    for (const tag of ['80', 'a1', 'a2', '83', '84', '85', 'a6', 'a7', 'a8', '0c', '89', 'a9']) {
      refusesNames(
        [{ type: 'raw', der: `${tag}0161` }],
        new RegExp(
          `^create CSR: extensions\\[0\\]\\.names\\[0\\]\\.der starts with tag ${tag}, which isn't a name's: use a0, 81, 82, a3, a4, a5, 86, 87 or 88 \\(\\[0\\] to \\[8\\], constructed where the form is\\)$`,
        ),
      );
    }
  });

  test('refuses an otherName value given with the [0] around it', () => {
    for (const der of ['a0030c0161', '800161']) {
      refusesNames(
        [other({ der })],
        /^create CSR: extensions\[0\]\.names\[0\]\.value\.der starts with the \[0\] around the value; give only the value inside it, such as 0c0161$/,
      );
    }
  });

  test('takes an otherName value as one DER element', () => {
    takes(other({ der: '30080c03616263020101' }), other({ der: '0c0161' }));
    for (const der of ['', '0c01', '0c0161ff']) {
      refusesNames(
        [other({ der })],
        /^create CSR: extensions\[0\]\.names\[0\]\.value\.der must be one DER element in hex with a minimal tag and length \(the value without its \[0\]\), such as 0c0161$/,
      );
    }
    for (const der of ['0c0', 1]) {
      refusesNames(
        [other({ der })],
        /^create CSR: extensions\[0\]\.names\[0\]\.value\.der must be hex in whole bytes: one DER element \(the value without its \[0\]\), such as 0c0161$/,
      );
    }
  });
});
