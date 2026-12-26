import { types } from 'node:util';
import { Refusal } from './errors.ts';

// C0 controls and DEL: a config file can't carry them reliably, and no name or subject needs them
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

// one arc of a dotted object identifier: decimal, no leading zeros
const ARC = /^(0|[1-9][0-9]*)$/;

/**
 * True for hex digits in whole bytes, at least one. Not one pattern with a repeated group: on megabytes of text
 * that overflows the regular expression's stack.
 */
export function isHex(value: string): boolean {
  return value !== '' && value.length % 2 === 0 && !/[^0-9A-Fa-f]/.test(value);
}

/** A dotted object identifier OpenSSL can encode: under arcs 0 and 1 the second arc is 39 at most (X.660) */
export function isOid(value: string): boolean {
  const arcs = value.split('.');
  if (arcs.length < 2 || !arcs.every((arc) => ARC.test(arc))) return false;
  const [first, second] = arcs;
  return first === '2' || ((first === '0' || first === '1') && Number(second) <= 39);
}

/** Refuses anything but a non-empty string without control characters; `path` names the option, e.g. subject[0][0].value */
export function checkText(step: string, path: string, value: unknown): asserts value is string {
  if (typeof value !== 'string' || value === '') {
    throw new Refusal(step, `${path} must be a non-empty string`);
  }
  if (CONTROL.test(value)) {
    throw new Refusal(step, `${path} contains a control character (such as a line break or tab); remove it`);
  }
  // a lone surrogate would be written as U+FFFD, a different character
  if (!value.isWellFormed()) {
    throw new Refusal(step, `${path} isn't well-formed Unicode (it holds a lone surrogate)`);
  }
}

export function isAscii(value: string): boolean {
  // eslint-disable-next-line no-control-regex
  return /^[\u0000-\u007f]*$/.test(value);
}

/** Refuses text that isn't ASCII, for values OpenSSL writes as IA5String or reads as ASCII */
export function checkAscii(step: string, path: string, value: string, hint: string): void {
  if (!isAscii(value)) {
    throw new Refusal(step, `${path} must be ASCII: ${hint}`);
  }
}

export function checkOid(step: string, path: string, value: unknown): asserts value is string {
  if (typeof value !== 'string' || !isOid(value)) {
    throw new Refusal(step, `${path} must be an object identifier in dotted form, such as 1.3.6.1.4.1.311.20.2.3`);
  }
}

/**
 * Refuses an options object that isn't one, or that has a field outside `allowed`, so a misspelt option with a value is
 * never ignored (one given as undefined is refused here too, but snapshot has left it out of an operation's options).
 * `noun` is what a refusal calls the fields: 'field' for a parse result.
 */
export function checkFields(
  step: string,
  path: string,
  value: unknown,
  allowed: readonly string[],
  noun: 'option' | 'field' = 'option',
): Record<string, unknown> {
  // options are copied first (snapshot), so anything but a plain object is a Date, a Map, ..., whose content
  // Object.keys doesn't show
  if (typeof value !== 'object' || value === null || Object.getPrototypeOf(value) !== Object.prototype) {
    throw new Refusal(step, `${path} must be a plain object`);
  }
  const unknown = Object.keys(value).find((field) => !allowed.includes(field));
  if (unknown !== undefined) {
    throw new Refusal(step, `${path} has no ${noun} ${quoted(unknown)}; the ${noun}s are ${allowed.join(', ')}`);
  }
  return value as Record<string, unknown>;
}

// the getter AbortSignal's own methods read, which throws for anything but a real AbortSignal
// eslint-disable-next-line @typescript-eslint/no-non-null-assertion, @typescript-eslint/unbound-method -- it exists on the prototype, and is only called with .call
const ABORTED = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')!.get!;

/**
 * Whether the value is a real AbortSignal. instanceof alone takes an object made from its prototype
 * (Object.create(AbortSignal.prototype)), whose aborted getter then throws, and a Proxy, whose traps can throw or lie
 * to whoever uses it later. Everything is read inside the try: a Proxy's getPrototypeOf trap runs on instanceof.
 */
function isAbortSignal(value: unknown): value is AbortSignal {
  try {
    if (types.isProxy(value) || !(value instanceof AbortSignal)) return false;
    return typeof ABORTED.call(value) === 'boolean';
  } catch {
    return false;
  }
}

/** The longest a caller's value is shown in a refusal; the rest is cut */
export const MAX_SHOWN = 100;

/**
 * A caller's value as text for a refusal, which never throws and never quotes a function's source or a symbol's
 * description (either can hold a secret). String() throws for an object whose toString and valueOf aren't functions
 * ({ toString: null }), so that falls back to the object's kind, and to a fixed text if even that throws (a
 * Symbol.toStringTag getter). Control characters are escaped, so a refusal can't forge lines in a log, and the text is
 * cut at MAX_SHOWN characters.
 */
export function shown(value: unknown): string {
  return escaped(cut(asText(value)));
}

/** A string in quotes, as JSON writes it, and any other value as shown() shows it */
export function quoted(value: unknown): string {
  return typeof value === 'string' ? escaped(JSON.stringify(cut(value))) : shown(value);
}

function asText(value: unknown, seen: unknown[] = []): string {
  if (typeof value === 'function') return '[function]';
  if (typeof value === 'symbol' || isBoxedSymbol(value)) return '[symbol]';
  try {
    // String() of a list writes its items with String() too, a function's source among them; a cycle is written as
    // nothing, as String() writes it, and the items stop once the text is longer than is shown
    if (Array.isArray(value)) {
      if (seen.includes(value)) return '';
      const items: string[] = [];
      let length = 0;
      for (let i = 0; i < value.length && length <= MAX_SHOWN; i++) {
        const item: unknown = value[i];
        const text = item === undefined || item === null ? '' : asText(item, [...seen, value]);
        items.push(text);
        length += text.length + 1;
      }
      return items.join(',');
    }
    return String(value);
  } catch {
    try {
      return Object.prototype.toString.call(value);
    } catch {
      return '[object]';
    }
  }
}

/** Object(Symbol('x')), whose String() is its description */
function isBoxedSymbol(value: unknown): boolean {
  if (typeof value !== 'object' || value === null) return false;
  try {
    Symbol.prototype.valueOf.call(value);
    return true;
  } catch {
    return false;
  }
}

function cut(text: string): string {
  return text.length > MAX_SHOWN ? `${text.slice(0, MAX_SHOWN)}…` : text;
}

function escaped(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (character) => {
    return `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`;
  });
}

/** Refuses a signal that can't stop a command, before anything runs; callers without types can pass anything */
export function checkSignal(step: string, signal: unknown): void {
  if (signal !== undefined && !isAbortSignal(signal)) {
    throw new Refusal(
      step,
      "signal must be an AbortSignal (from an AbortController or AbortSignal.timeout); leave it out if the call can't be cancelled",
    );
  }
}

/**
 * A copy of the caller's options, read once: checks and writing then see the same values even if the caller passed
 * getters or a Proxy. A property given as undefined is left out, at every depth, as if it had not been given: the
 * checks and whoever uses the copy then agree on what is there, whether they look at the value or ask with `in`
 * (ADR 0004 decision 5). The AbortSignal is passed through as it is.
 */
export function snapshot<T extends { signal?: AbortSignal }>(step: string, options: T): T {
  // callers without types can pass anything
  const given: unknown = options;
  if (typeof given !== 'object' || given === null || Array.isArray(given)) {
    throw new Refusal(step, 'options must be an object');
  }
  let signal: AbortSignal | undefined;
  let copy: T;
  try {
    // reading the options can fail too: a getter may throw
    const { signal: givenSignal, ...rest } = options;
    signal = givenSignal;
    copy = structuredClone(rest) as T;
  } catch {
    // the clone error quotes the value it couldn't copy (a function's source, a symbol's description), which can be
    // a secret such as a passphrase, so it is never kept as the cause
    throw new Refusal(step, 'options must be plain data (strings, numbers, lists and objects)');
  }
  tidyCopy(step, copy);
  checkSignal(step, signal);
  if (signal !== undefined) copy.signal = signal;
  return copy;
}

/**
 * Goes through the copy once, without recursion, so however deep it is there is no stack to overflow. Refuses a list
 * with a hole, such as [, 'a'] (going through it would skip the missing item), and deletes an object's properties whose
 * value is undefined. A list keeps an item given as undefined: leaving it out would move the items after it, so the
 * checks refuse it where it is.
 */
function tidyCopy(step: string, options: object): void {
  const seen = new Set<object>();
  const waiting: [string, unknown][] = [['options', options]];
  for (let next = waiting.pop(); next !== undefined; next = waiting.pop()) {
    const [path, value] = next;
    if (typeof value !== 'object' || value === null || seen.has(value) || ArrayBuffer.isView(value)) continue;
    seen.add(value);
    // only index keys count (below the length: 4294967295 is no index): structuredClone keeps other own properties,
    // which would hide a hole
    if (
      Array.isArray(value) &&
      Object.keys(value).filter((key) => /^(0|[1-9][0-9]*)$/.test(key) && Number(key) < value.length).length <
        value.length
    ) {
      throw new Refusal(step, `${path} is a list with a missing item`);
    }
    for (const [key, item] of Object.entries(value)) {
      if (item === undefined) {
        // deleting leaves an own property named __proto__ out too, where writing a new object would set its prototype
        if (!Array.isArray(value)) Reflect.deleteProperty(value, key);
        continue;
      }
      const at = Array.isArray(value) ? `${path}[${key}]` : path === 'options' ? key : `${path}.${key}`;
      waiting.push([at, item]);
    }
  }
}

/** One of `choices`, or `fallback` when the option is left out */
export function checkChoice<T extends string>(
  step: string,
  path: string,
  value: unknown,
  choices: readonly T[],
  fallback: T,
): T {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || !(choices as readonly string[]).includes(value)) {
    throw new Refusal(step, `${path} must be ${choices.join(' or ')}`);
  }
  return value as T;
}

/** YYMMDDHHMMSSZ (yearDigits 2) or YYYYMMDDHHMMSSZ (4) naming a real moment */
export function isTime(text: string, yearDigits: 2 | 4): boolean {
  const match = new RegExp(`^([0-9]{${yearDigits}})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z$`).exec(text);
  if (match === null) return false;
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  // RFC 5280 4.1.2.5.1: two-digit years 50 to 99 are 19xx
  const fullYear = yearDigits === 4 ? year : year >= 50 ? 1900 + year : 2000 + year;
  const date = new Date(Date.UTC(fullYear, month - 1, day, hour, minute, second));
  // Date.UTC reads years 0 to 99 as 1900 to 1999
  date.setUTCFullYear(fullYear);
  return (
    date.getUTCFullYear() === fullYear &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day &&
    date.getUTCHours() === hour &&
    date.getUTCMinutes() === minute &&
    date.getUTCSeconds() === second
  );
}

/**
 * The largest DER element a raw form takes when signing, in bytes: far beyond any extension, name or attribute a
 * certificate holds, and small enough that a mistake can't make a certificate of megabytes. A parse result has no such
 * limit: it holds what OpenSSL reads (ADR 0003 decision 5).
 */
export const MAX_DER_BYTES = 65536;

/**
 * True for hex holding exactly one element with a minimal tag and definite length, of at most MAX_DER_BYTES, whose tag
 * isn't universal 0 (BER's end-of-contents, never a value). Its content isn't checked. Only the header is read, so a
 * length beyond the hex is refused without reading the rest.
 */
export function isOneDerElement(hex: string): boolean {
  if (hex.length > MAX_DER_BYTES * 2 || !isHex(hex)) return false;
  const size = hex.length / 2;
  const octet = (index: number): number | undefined =>
    index < size ? parseInt(hex.slice(index * 2, index * 2 + 2), 16) : undefined;
  const identifier = octet(0) ?? 0;
  // universal class, tag number 0, primitive or constructed
  if ((identifier & 0xdf) === 0) return false;
  let offset = 1;
  // a high tag number continues in the following bytes, 7 bits each: only from 31, without a leading zero, and at
  // most the 31 bits OpenSSL reads
  if ((identifier & 0x1f) === 0x1f) {
    if (octet(offset) === 0x80) return false;
    let tag = 0;
    let next: number;
    do {
      const read = octet(offset++);
      if (read === undefined) return false;
      next = read;
      tag = tag * 128 + (next & 0x7f);
      if (tag > 0x7fffffff) return false;
    } while ((next & 0x80) !== 0);
    if (tag < 31) return false;
  }
  const first = octet(offset++);
  if (first === undefined || first === 0x80) return false;
  let length = first;
  if (first > 0x80) {
    const count = first & 0x7f;
    if (count > 4 || offset + count > size) return false;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (octet(offset++) ?? 0);
    // DER uses the fewest length octets: the long form only from 128, and no leading zero octet
    if (length < 0x80 || length < 256 ** (count - 1)) return false;
  }
  return offset + length === size;
}

/**
 * Refuses `value` unless isOneDerElement takes it, saying why: over MAX_DER_BYTES, universal tag 0, or not one
 * minimal element. `path` names the field, `what` says which bytes it holds and `example` is a good value.
 */
export function checkDerElement(
  step: string,
  path: string,
  value: unknown,
  what: string,
  example: string,
): asserts value is string {
  if (typeof value === 'string' && isOneDerElement(value)) return;
  if (typeof value !== 'string' || (value !== '' && !isHex(value))) {
    throw new Refusal(step, `${path} must be hex in whole bytes: one DER element (${what}), such as ${example}`);
  }
  if (value.length > MAX_DER_BYTES * 2) {
    throw new Refusal(
      step,
      `${path} is ${value.length / 2} bytes, more than the ${MAX_DER_BYTES} one raw element may hold; give it in its typed form, or leave it out`,
    );
  }
  if (/^[02]0/i.test(value)) {
    throw new Refusal(
      step,
      `${path} starts with universal tag 0, which no value has (BER's end-of-contents); give one DER element (${what}), such as ${example}`,
    );
  }
  throw new Refusal(
    step,
    `${path} must be one DER element in hex with a minimal tag and length (${what}), such as ${example}`,
  );
}
