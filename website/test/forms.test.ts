// The tasks of the try page (src/try-forms.ts) and its viewer
// (src/try-view.ts): every task, with every choice of every field, runs
// through the WASI host on every release line the page offers
// (target/website-wasm/<feature>.wasm, `make website-wasm`); the command
// the page shows reads back to the arguments; each validation rule refuses
// what it should. Run with `make website-test`.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { split } from '../src/argv.ts';
import {
  TASKS,
  display,
  freeName,
  outputsOf,
  initialValues,
  kindOf,
  problem,
  problems,
  subject,
  type Catalog,
  type Field,
  type FileKind,
  type Task,
} from '../src/try-forms.ts';
import { VIEW_LIMIT, hexdump, view } from '../src/try-view.ts';
import { run } from '../src/wasi.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '../..');
const LINES = (
  JSON.parse(readFileSync(join(ROOT, 'website/src/lines.json'), 'utf8')) as {
    lines: { feature: string }[];
  }
).lines.map(l => l.feature);

const decoder = new TextDecoder();
/** Exit codes: success, and baldssl's failure (OpenSSL's `1`). */
const OK = 0;

const task = (id: string): Task => {
  const found = TASKS.find(t => t.id === id);
  assert.ok(found, id);
  return found;
};

const catalog = (files: Map<string, Uint8Array>): Catalog =>
  new Map([...files].map(([n, b]) => [n, kindOf(b)]));

/** Every value a field can take that is worth running: each choice. */
const choicesOf = (field: Field): string[] =>
  field.type === 'choice' ? field.options.map(o => o.value) : [];

// mulberry32 (Tommy Ettinger's generator, public domain,
// https://gist.github.com/tommyettinger/46a874533244883189143505d203312c),
// as in wasi.test.ts: deterministic, so a failing case replays from its seed.
const MULBERRY_INCREMENT = 0x6d2b79f5;
const MULBERRY_SHIFT_A = 15;
const MULBERRY_SHIFT_B = 7;
const MULBERRY_SHIFT_C = 14;
const MULBERRY_MUL = 61;
const TWO_TO_32 = 2 ** 32;
const generator = (initial: number): (() => number) => {
  let seed = initial;
  return () => {
    seed = (seed + MULBERRY_INCREMENT) | 0;
    let t = Math.imul(seed ^ (seed >>> MULBERRY_SHIFT_A), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> MULBERRY_SHIFT_B), MULBERRY_MUL | t)) ^ t;
    return ((t ^ (t >>> MULBERRY_SHIFT_C)) >>> 0) / TWO_TO_32;
  };
};
/** The randomized cases of each property. */
const CASES = 500;
/** Characters of random names: every one `-subj` treats specially. */
const NAME_ALPHABET = [...'aZ09 .-\'"\\/+=,;<>#', 'é', '\u{1F512}'];
/** The longest random name: the attributes' upper bound (RFC 5280). */
const NAME_MAX = 64;

const randomName = (random: () => number): string =>
  Array.from(
    { length: 1 + Math.floor(random() * (NAME_MAX - 1)) },
    () => NAME_ALPHABET[Math.floor(random() * NAME_ALPHABET.length)] ?? 'a',
  ).join('');

test('the command shown reads back to the arguments', () => {
  for (let seed = 1; seed <= CASES; seed++) {
    const random = generator(seed);
    for (const t of TASKS) {
      const values = initialValues(t, new Map());
      for (const field of t.fields) {
        if (field.type === 'text') {
          values[field.id] = randomName(random);
        } else if (field.type === 'file') {
          values[field.id] = `in ${randomName(random)}.pem`;
        }
      }
      const args = t.build(values);
      assert.deepEqual(split(display(args)), args, `seed ${seed}: ${t.id}`);
      assert.ok(display(args).startsWith('baldssl '), t.id);
    }
  }
});

test("-subj's escaping: each value reaches the certificate as written", async () => {
  const module = await WebAssembly.compile(
    readFileSync(join(ROOT, `target/website-wasm/${LINES[0]}.wasm`)),
  );
  for (let seed = 1; seed <= CASES / 10; seed++) {
    const name = randomName(generator(seed));
    const made = await run(module, {
      args: [
        'req',
        '-x509',
        '-newkey',
        'ed25519',
        '-noenc',
        '-keyout',
        'k.pem',
        '-out',
        'c.crt',
        '-utf8',
        '-subj',
        subject([['CN', name]]),
      ],
    });
    assert.equal(
      made.exitCode,
      OK,
      `seed ${seed}: ${name}: ${decoder.decode(made.stderr)}`,
    );
    // A backslash is printed unescaped by baldssl (#283), and so as stored.
    const shown = await run(module, {
      args: ['x509', '-in', 'c.crt', '-noout', '-subject'],
      files: made.files,
    });
    assert.equal(
      decoder.decode(shown.stdout),
      `subject=CN=${name}\n`,
      `seed ${seed}`,
    );
  }
});

/** A value for every optional field, valid. */
const FILLED: Record<string, string> = {
  organization: 'Acme, Inc.',
  country: 'BE',
  state: 'Hainaut',
  locality: 'Ogy',
  unit: 'Ops / R+D',
  email: 'ops@example.com',
  altNames: 'example.com, *.example.com, 192.0.2.1',
};

/** The files a task needs, made by the tasks before it. */
const ORDER = [
  'self-signed',
  'key',
  'request',
  'sign',
  'verify',
  'read-cert',
  'read-key',
  'read-request',
  'public-key',
  'derive',
] as const;

/**
 * What a task needs that no task before it leaves: `derive` takes an X25519
 * key and the public key of another, where the tasks before leave an EC key
 * in key.pem.
 */
const SETUP: Partial<Record<(typeof ORDER)[number], string[][]>> = {
  derive: [
    ['genpkey', '-algorithm', 'X25519', '-out', 'key.pem'],
    ['genpkey', '-algorithm', 'X25519', '-out', 'peer.pem'],
    ['pkey', '-in', 'peer.pem', '-pubout', '-out', 'pub.pem'],
  ],
};

test('every task is in the order run', () => {
  assert.deepEqual([...TASKS.map(t => t.id)].sort(), [...ORDER].sort());
});

for (const feature of LINES) {
  test(`every task and choice runs, as ${feature}`, async () => {
    const module = await WebAssembly.compile(
      readFileSync(join(ROOT, `target/website-wasm/${feature}.wasm`)),
    );
    let files = new Map<string, Uint8Array>();
    for (const id of ORDER) {
      for (const args of SETUP[id] ?? []) {
        const made = await run(module, { args, files });
        assert.equal(made.exitCode, OK, `${feature} setup: ${args.join(' ')}`);
        files = made.files;
      }
      const t = task(id);
      const base = initialValues(t, catalog(files));
      assert.deepEqual(problems(t, base, catalog(files)), new Map(), id);
      // Every combination of the choices (Ed25519 with each digest, each
      // use with each key type), then one with every optional field.
      let variants: Record<string, string>[] = [base];
      for (const field of t.fields) {
        const choices = choicesOf(field);
        if (choices.length > 0) {
          variants = variants.flatMap(v =>
            choices.map(value => ({ ...v, [field.id]: value })),
          );
        }
      }
      const everything = { ...base };
      for (const [id, value] of Object.entries(FILLED)) {
        if (id in everything) {
          everything[id] = value;
        }
      }
      variants.push(everything);
      assert.deepEqual(problems(t, everything, catalog(files)), new Map(), id);
      for (const values of variants) {
        const args = t.build(values);
        const out = await run(module, { args, files });
        assert.equal(
          out.exitCode,
          OK,
          `${feature} ${display(args)}: ${decoder.decode(out.stderr)}`,
        );
        files = out.files;
      }
    }
    // What the tasks made is what they said.
    const kinds = new Map([...files].map(([n, b]) => [n, kindOf(b)]));
    const expected: [string, FileKind][] = [
      ['ca-key.pem', 'private key'],
      ['ca.crt', 'certificate'],
      ['key.pem', 'private key'],
      ['request.csr', 'request'],
      ['issued.crt', 'certificate'],
      ['pub.pem', 'public key'],
      ['shared.bin', 'other'],
    ];
    for (const [name, kind] of expected) {
      assert.equal(kinds.get(name), kind, `${feature}: ${name}`);
    }
  });
}

test('each field refuses what it should', () => {
  const selfSigned = task('self-signed');
  const field = (id: string): Field => {
    const found = selfSigned.fields.find(f => f.id === id);
    assert.ok(found, id);
    return found;
  };
  const none: Catalog = new Map();
  const refused: [string, string][] = [
    ['commonName', ''],
    ['commonName', 'x'.repeat(NAME_MAX + 1)],
    ['commonName', 'a\nb'],
    ['country', 'be'],
    ['country', 'BEL'],
    ['days', '0'],
    ['days', '36501'],
    ['days', '1.5'],
    ['days', ''],
    ['keyType', 'rsa'],
    ['keyOut', ''],
    ['keyOut', '../key.pem'],
    ['keyOut', 'dir/key.pem'],
    ['keyOut', '-text'],
    ['keyOut', '.'],
  ];
  for (const [id, value] of refused) {
    assert.notEqual(
      problem(field(id), value, none),
      null,
      `${id}=${JSON.stringify(value)}`,
    );
  }
  const accepted: [string, string][] = [
    ['commonName', 'x'.repeat(NAME_MAX)],
    ['commonName', 'café / a+b = c'],
    ['country', 'BE'],
    ['country', ''],
    ['organization', ''],
    ['days', '1'],
    ['days', '36500'],
    ['keyOut', 'clé.pem'],
  ];
  for (const [id, value] of accepted) {
    assert.equal(
      problem(field(id), value, none),
      null,
      `${id}=${JSON.stringify(value)}`,
    );
  }
  // A file field needs a file of its kind.
  const request = task('request');
  const key = request.fields.find(f => f.id === 'key');
  assert.ok(key);
  assert.notEqual(problem(key, '', none), null);
  const withKey: Catalog = new Map([['k.pem', 'private key']]);
  assert.equal(problem(key, 'k.pem', withKey), null);
  assert.notEqual(
    problem(key, 'k.pem', new Map([['k.pem', 'certificate']])),
    null,
  );
});

test('subject escapes what -subj reads as syntax, and drops empty values', () => {
  assert.equal(
    subject([
      ['C', 'BE'],
      ['O', ''],
      ['CN', 'a/b+c=d\\e'],
    ]),
    '/C=BE/CN=a\\/b\\+c\\=d\\\\e',
  );
});

test('kindOf reads the PEM label', () => {
  const pem = (label: string): Uint8Array =>
    new TextEncoder().encode(
      `-----BEGIN ${label}-----\nAAAA\n-----END ${label}-----\n`,
    );
  assert.equal(kindOf(pem('CERTIFICATE')), 'certificate');
  assert.equal(kindOf(pem('CERTIFICATE REQUEST')), 'request');
  assert.equal(kindOf(pem('PRIVATE KEY')), 'private key');
  assert.equal(kindOf(pem('EC PRIVATE KEY')), 'private key');
  assert.equal(kindOf(pem('ENCRYPTED PRIVATE KEY')), 'private key');
  assert.equal(kindOf(pem('PUBLIC KEY')), 'public key');
  const DER_SEQUENCE = 0x30;
  assert.equal(kindOf(new Uint8Array([DER_SEQUENCE, 0, 0])), 'other');
});

test('the viewer: text as text, binary as a hex dump, large files cut', () => {
  const text = new TextEncoder().encode('-----BEGIN CERTIFICATE-----\nAA==\n');
  assert.deepEqual(view(text), {
    form: 'text',
    content: '-----BEGIN CERTIFICATE-----\nAA==\n',
    truncated: false,
  });
  // 0x30 0x82 ...: DER, and not UTF-8.
  const der = new Uint8Array([0x30, 0x82, 0x01, 0x0a, 0x41, 0x42, 0x00]);
  assert.equal(view(der).form, 'hex');
  // The layout of `hexdump -C`.
  const SIXTEEN = 16;
  const bytes = Uint8Array.from({ length: SIXTEEN + 1 }, (_, i) => i + 0x41);
  assert.equal(
    hexdump(bytes),
    '00000000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  |ABCDEFGHIJKLMNOP|\n' +
      '00000010  51                                                |Q|',
  );
  // Text with a control character is binary.
  assert.equal(view(new TextEncoder().encode('a\u0001b')).form, 'hex');
  const big = new Uint8Array(VIEW_LIMIT + 1).fill(0x61);
  const shown = view(big);
  assert.equal(shown.truncated, true);
  assert.equal(shown.content.length, VIEW_LIMIT);
});

test('other names: DNS names and IPv4 addresses, checked', () => {
  const field = task('self-signed').fields.find(f => f.id === 'altNames');
  assert.ok(field);
  const none: Catalog = new Map();
  for (const ok of [
    '',
    'example.com',
    'example.com, www.example.com',
    '*.example.com',
    '192.0.2.1',
    'a-b.example, 10.0.0.255',
  ]) {
    assert.equal(problem(field, ok, none), null, ok);
  }
  for (const bad of [
    'exa mple.com',
    '-example.com',
    'example-.com',
    'a.*.example.com',
    '256.0.0.1',
    'http://example.com',
    `${'a'.repeat(64)}.example`,
    Array.from({ length: 21 }, (_, i) => `h${i}.example`).join(','),
  ]) {
    assert.notEqual(problem(field, bad, none), null, bad);
  }
  const selfSigned = task('self-signed');
  const values = {
    ...initialValues(selfSigned, none),
    altNames: 'example.com, 192.0.2.1',
  };
  assert.ok(
    selfSigned
      .build(values)
      .join(' ')
      .includes('-addext subjectAltName=DNS:example.com,IP:192.0.2.1'),
  );
});

test('the key task makes RSA keys, which req does not take', () => {
  const none: Catalog = new Map();
  const key = task('key');
  const values = { ...initialValues(key, none), keyAlgorithm: 'rsa-2048' };
  assert.deepEqual(key.build(values).slice(0, 5), [
    'genpkey',
    '-algorithm',
    'RSA',
    '-pkeyopt',
    'rsa_keygen_bits:2048',
  ]);
  const keyType = task('self-signed').fields.find(f => f.id === 'keyType');
  assert.ok(keyType !== undefined);
  assert.notEqual(problem(keyType, 'rsa-2048', none), null);
});

test('outputsOf: the files after -out and -keyout', () => {
  assert.deepEqual(
    outputsOf([
      'req',
      '-x509',
      '-keyout',
      'k.pem',
      '-out',
      'c.crt',
      '-days',
      '1',
    ]),
    ['k.pem', 'c.crt'],
  );
  assert.deepEqual(outputsOf(['x509', '-in', 'c.crt', '-noout', '-text']), []);
  assert.deepEqual(outputsOf(['genpkey', '-out']), []);
  // What every task writes is what its output fields name.
  for (const t of TASKS) {
    const values = initialValues(t, new Map());
    const outputs = t.fields
      .filter(f => f.type === 'output')
      .map(f => values[f.id]);
    assert.deepEqual(outputsOf(t.build(values)).sort(), outputs.sort(), t.id);
  }
});

test('freeName: the name itself, or the first number free', () => {
  const taken = (names: string[]) => (n: string) => names.includes(n);
  assert.equal(freeName('ca.crt', taken([])), 'ca.crt');
  assert.equal(freeName('ca.crt', taken(['ca.crt'])), 'ca-2.crt');
  assert.equal(freeName('ca.crt', taken(['ca.crt', 'ca-2.crt'])), 'ca-3.crt');
  assert.equal(freeName('ca-key.pem', taken(['ca-key.pem'])), 'ca-key-2.pem');
  assert.equal(freeName('key', taken(['key'])), 'key-2');
  assert.equal(freeName('.hidden', taken(['.hidden'])), '.hidden-2');
});
