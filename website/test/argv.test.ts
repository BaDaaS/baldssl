// The command line of the page (src/argv.ts): bash's splitting, without a
// shell. Run with `node --test website/test/argv.test.ts`.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { ArgvError, quote, split } from '../src/argv.ts';

const EXAMPLES = join(
  dirname(fileURLToPath(import.meta.url)),
  '../src/examples.json',
);

interface Example {
  id: string;
  section: string;
  status?: string;
  lines: string[];
}

const examples = (): Example[] =>
  (JSON.parse(readFileSync(EXAMPLES, 'utf8')) as { examples: Example[] })
    .examples;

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
const CASES = 3000;
/** The most arguments, and characters per argument, of a random case. */
const MAX_ARGS = 6;
const MAX_CHARS = 10;
/**
 * The characters random arguments are made of: every quoting case (both
 * quotes, a backslash, blanks, a newline, the shell's syntax), letters,
 * and non-ASCII.
 */
const ALPHABET = [...'ab-=/:.\'"\\ \t\n|&;<>$`()#*?~', 'é', 'ü', '\u{1F512}'];

const randomArgs = (random: () => number): string[] =>
  Array.from({ length: Math.floor(random() * MAX_ARGS) }, () =>
    Array.from(
      { length: Math.floor(random() * MAX_CHARS) },
      () => ALPHABET[Math.floor(random() * ALPHABET.length)] ?? '',
    ).join(''),
  );

test('quote is a section of split: split(quote(args)) = args', () => {
  for (let seed = 1; seed <= CASES; seed++) {
    const args = randomArgs(generator(seed));
    const line = `openssl ${args.map(quote).join(' ')}`;
    assert.deepEqual(split(line), args, `seed ${seed}: ${line}`);
  }
});

test('split never throws anything but ArgvError', () => {
  for (let seed = 1; seed <= CASES; seed++) {
    const random = generator(seed);
    const line = randomArgs(random).join(random() < 1 / 2 ? ' ' : '');
    try {
      split(line);
    } catch (e) {
      assert.ok(e instanceof ArgvError, `seed ${seed}: ${line}: ${e}`);
    }
  }
});

test('quoting, as bash reads it', () => {
  const cases: [string, string[]][] = [
    ['x509 -in cert.crt -noout', ['x509', '-in', 'cert.crt', '-noout']],
    ['  x509\t -noout  ', ['x509', '-noout']],
    ["req -subj '/CN=a b'", ['req', '-subj', '/CN=a b']],
    ['req -subj "/CN=a b"', ['req', '-subj', '/CN=a b']],
    [String.raw`req -subj /CN=a\ b`, ['req', '-subj', '/CN=a b']],
    [String.raw`a'b'"c"\d`, ['abcd']],
    ["''", ['']],
    ['""', ['']],
    // In double quotes a backslash escapes only $ ` " \ and a newline.
    [String.raw`"\$ \" \\ \n"`, [String.raw`$ " \ \n`]],
    // In single quotes nothing is special.
    [String.raw`'$x \ "'`, [String.raw`$x \ "`]],
    // A line continuation, outside and inside double quotes.
    ['x509 \\\n  -noout', ['x509', '-noout']],
    ['"a\\\nb"', ['ab']],
    // A # inside a word is a character.
    ['pass:a#b', ['pass:a#b']],
    // The program name is dropped, once.
    ['openssl version', ['version']],
    ['baldssl version', ['version']],
    ['openssl openssl', ['openssl']],
    ['', []],
  ];
  for (const [line, args] of cases) {
    assert.deepEqual(split(line), args, line);
  }
});

test('what a shell would act on is refused', () => {
  for (const line of [
    'x509 -in a | head',
    'x509 -in a > out',
    'x509 < a',
    'x509; rm -rf x',
    'x509 &',
    'echo $HOME',
    'echo `id`',
    'echo $(id)',
    'echo "$HOME"',
    'echo "`id`"',
    '# a comment',
    'x509 -in a\nx509 -in b',
    "req -subj '/CN=a",
    'req -subj "/CN=a',
    'trailing \\',
    'a\0b',
  ]) {
    assert.throws(() => split(line), ArgvError, line);
  }
});

/**
 * The supported tasks that take a shell, by id: they redirect output or join
 * commands, which the page refuses.
 */
const SHELL_TASKS: ReadonlySet<string> = new Set(['key-matches-cert']);

test('every Common task without shell syntax pastes in as shown', () => {
  const tasks = examples().filter(
    e => e.section === 'tasks' && e.status === 'supported',
  );
  const ids = new Set(tasks.map(e => e.id));
  assert.ok([...SHELL_TASKS].every(id => ids.has(id)));
  assert.ok(tasks.length > SHELL_TASKS.size);
  for (const e of tasks) {
    if (SHELL_TASKS.has(e.id)) {
      assert.throws(() => split(e.lines.join('\n')), ArgvError, e.id);
      continue;
    }
    const args = split(e.lines.join('\n'));
    assert.ok(args.length > 0, e.id);
    assert.ok(!args.includes('openssl'), e.id);
  }
});
