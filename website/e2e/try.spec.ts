// The page that runs baldssl in the browser (try.html), in headless
// Chromium, against the built site: what it makes, what it refuses, and
// what it never does (fetch elsewhere, run HTML as markup, keep a Worker,
// replace a file without asking).
//
// The keys and certificates it makes are checked with a real OpenSSL,
// named by OPENSSL (`openssl` on the PATH by default).

import { expect, test, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { MAX_FILE_BYTES } from '../src/wasi.ts';

const OPENSSL = process.env['OPENSSL'] ?? 'openssl';
/** How long a command may take: the first fetches and compiles a module. */
const RUN_MS = 60_000;
/** The first bytes of an empty WebAssembly module (version 1). */
const EMPTY_MODULE = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
/** The release lines the page offers (src/lines.json). */
const LINES = (
  JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../src/lines.json'),
      'utf8',
    ),
  ) as { lines: { feature: string; label: string }[] }
).lines;

/** What a page did: its requests, and its errors and warnings. */
interface Watch {
  requests: string[];
  problems: string[];
}

const watch = (page: Page): Watch => {
  const seen: Watch = { requests: [], problems: [] };
  page.on('request', r => seen.requests.push(r.url()));
  page.on('console', m => {
    if (m.type() === 'error' || m.type() === 'warning') {
      seen.problems.push(`${m.type()}: ${m.text()}`);
    }
  });
  page.on('pageerror', e => seen.problems.push(`pageerror: ${e.message}`));
  return seen;
};

const status = (page: Page) => page.locator('#try-status');

const open = async (page: Page): Promise<void> => {
  await page.goto('try.html');
  await expect(status(page)).toHaveText(/^Ready/);
};

/** Clicks Run and waits until the page says how it went. */
const runIt = async (page: Page): Promise<void> => {
  await page.locator('#try-run').click();
  await expect(status(page)).not.toHaveText(/^(Running|Ready)/, {
    timeout: RUN_MS,
  });
};

/** Types `command` and runs it. */
const run = async (page: Page, command: string): Promise<void> => {
  await page.locator('#try-command').fill(command);
  await runIt(page);
};

const file = (page: Page, name: string) =>
  page.locator(`#try-files li[data-file="${name}"]`);

/** Downloads a file through its button, into the test's directory. */
const download = async (
  page: Page,
  name: string,
  dir: (n: string) => string,
): Promise<string> => {
  const [d] = await Promise.all([
    page.waitForEvent('download'),
    file(page, name)
      .getByRole('button', { name: `Download ${name}` })
      .click(),
  ]);
  expect(d.suggestedFilename()).toBe(name);
  const path = dir(name);
  await d.saveAs(path);
  return path;
};

const openssl = (...args: string[]): string =>
  execFileSync(OPENSSL, args, { encoding: 'utf8' });

test('the first task makes a CA certificate and key that OpenSSL reads', async ({
  page,
}, info) => {
  const seen = watch(page);
  await open(page);
  await expect(page.locator('#try-task')).toHaveValue('self-signed');
  await expect(page.locator('#try-command')).toHaveValue(
    /^baldssl req \\\n {2}-x509/,
  );
  await runIt(page);
  await expect(status(page)).toHaveText('Done (run 1).');
  await expect(page.locator('#try-summary')).toContainText('Created ca.crt');
  await expect(page.locator('#try-summary')).toContainText(
    'It printed nothing',
  );
  await expect(file(page, 'ca-key.pem')).toContainText('private key');
  await expect(file(page, 'ca.crt')).toContainText('created by run 1');

  const key = await download(page, 'ca-key.pem', n => info.outputPath(n));
  const cert = await download(page, 'ca.crt', n => info.outputPath(n));
  expect(openssl('x509', '-in', cert, '-noout', '-subject')).toMatch(
    /CN\s*=\s*example\.com/,
  );
  expect(openssl('verify', '-CAfile', cert, cert)).toMatch(/: OK\n$/);
  // The key is the certificate's.
  expect(openssl('pkey', '-in', key, '-pubout')).toBe(
    openssl('x509', '-in', cert, '-noout', '-pubkey'),
  );
  expect(seen.problems).toEqual([]);
});

test('a CA, a key, a request, a certificate it issues, and the check', async ({
  page,
}, info) => {
  const seen = watch(page);
  await open(page);
  await runIt(page);
  for (const task of ['key', 'request', 'sign', 'verify']) {
    await page.locator('#try-task').selectOption(task);
    await runIt(page);
    await expect(page.locator('#try-summary li').first()).toContainText(
      'exit code 0',
    );
  }
  await expect(page.locator('#try-stdout')).toHaveText('issued.crt: OK\n');
  const ca = await download(page, 'ca.crt', n => info.outputPath(n));
  const issued = await download(page, 'issued.crt', n => info.outputPath(n));
  expect(openssl('verify', '-CAfile', ca, issued)).toMatch(/: OK\n$/);
  expect(seen.problems).toEqual([]);
});

test('more options: names, a TLS use and a digest, as OpenSSL reads them', async ({
  page,
}, info) => {
  await open(page);
  await page.getByText('More options').click();
  await page.locator('#try-field-altNames').fill('example.com, 192.0.2.1');
  await page.locator('#try-field-usage').selectOption('tls');
  await page.locator('#try-field-digest').selectOption('sha384');
  await page.locator('#try-field-organization').fill('Acme, Inc.');
  await runIt(page);
  await expect(status(page)).toHaveText('Done (run 1).');
  const cert = await download(page, 'ca.crt', n => info.outputPath(n));
  const text = openssl('x509', '-in', cert, '-noout', '-text');
  expect(text).toContain('DNS:example.com, IP Address:192.0.2.1');
  expect(text).toContain('CA:FALSE');
  expect(text).toContain('TLS Web Server Authentication');
  expect(text).toContain('ecdsa-with-SHA384');
  expect(text).toContain('O=Acme, Inc.');
});

test('a command that would replace files asks first', async ({ page }) => {
  await open(page);
  await runIt(page);
  const before = await file(page, 'ca.crt').textContent();
  await page.locator('#try-run').click();
  await expect(page.locator('#try-confirm')).toBeVisible();
  await expect(page.locator('#try-confirm-text')).toHaveText(
    'ca-key.pem and ca.crt already exist.',
  );
  await expect(page.locator('#try-run')).toBeDisabled();

  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(status(page)).toHaveText('Not run: nothing was replaced.');
  await expect(file(page, 'ca.crt')).toHaveText(before ?? '');

  await page.locator('#try-run').click();
  await page.getByRole('button', { name: 'Write to new names' }).click();
  await expect(status(page)).toHaveText('Done (run 2).', { timeout: RUN_MS });
  await expect(file(page, 'ca-2.crt')).toContainText('created by run 2');
  await expect(file(page, 'ca.crt')).toContainText('created by run 1');

  await page.locator('#try-run').click();
  await page.getByRole('button', { name: 'Replace them and run' }).click();
  await expect(status(page)).toHaveText('Done (run 3).', { timeout: RUN_MS });
  await expect(page.locator('#try-summary')).toContainText(
    'Replaced ca-2.crt: the previous one is gone',
  );

  // A command typed by hand: replacing, or cancelling, only.
  await page
    .locator('#try-command')
    .fill('genpkey -algorithm ED25519 -out ca.crt');
  await page.locator('#try-run').click();
  await expect(page.locator('#try-confirm')).toBeVisible();
  await expect(
    page.getByRole('button', { name: 'Write to new names' }),
  ).toBeHidden();
});

for (const { feature, label } of LINES) {
  test(`behaves as ${label}`, async ({ page }) => {
    await open(page);
    await page.locator('#try-line').selectOption(feature);
    await run(page, 'version');
    await expect(page.locator('#try-stdout')).toContainText(
      `(feature ${feature})`,
    );
    await expect(page.locator('#try-summary')).toContainText(`as ${label}`);
  });
}

test('the viewer shows text as text and binary as a hex dump', async ({
  page,
}) => {
  await open(page);
  await runIt(page);
  await file(page, 'ca.crt')
    .getByRole('button', { name: 'View ca.crt' })
    .click();
  await expect(page.locator('#try-viewer-content')).toHaveText(
    /^-----BEGIN CERTIFICATE-----\n/,
  );
  await run(page, 'x509 -in ca.crt -outform DER -out ca.der');
  await file(page, 'ca.der')
    .getByRole('button', { name: 'View ca.der' })
    .click();
  await expect(page.locator('#try-viewer-meta')).toContainText(
    'binary, shown in hexadecimal',
  );
  await expect(page.locator('#try-viewer-content')).toHaveText(
    /^00000000 {2}30 82 /,
  );
});

test('nothing is fetched but the site, a module once, and no Worker stays', async ({
  page,
  baseURL,
}) => {
  const seen = watch(page);
  await open(page);
  await run(page, 'genpkey -algorithm ED25519 -out k.pem');
  await run(page, 'pkey -in k.pem -noout -text');
  const origin = new URL(baseURL ?? '').origin;
  expect(seen.requests.filter(u => new URL(u).origin !== origin)).toEqual([]);
  expect(seen.requests.filter(u => u.endsWith('.wasm'))).toHaveLength(1);
  expect(page.workers()).toHaveLength(0);
  expect(seen.problems).toEqual([]);
});

test('the copy button puts the command, as shown, on the clipboard', async ({
  page,
  context,
}) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const seen = watch(page);
  await open(page);
  const command = page.locator('#try-command');
  const copy = page.locator('#try-copy');
  const clipboard = (): Promise<string> =>
    page.evaluate(() => navigator.clipboard.readText());

  // The command the form writes, backslash continuations included.
  await expect(copy).toBeEnabled();
  await copy.click();
  await expect(copy).toHaveText('Copied');
  expect(await clipboard()).toBe(await command.inputValue());
  expect(await clipboard()).toMatch(/^baldssl req \\\n {2}-x509/);
  await expect(copy).toHaveText('Copy');

  // A command edited by hand is copied as edited.
  await command.fill('baldssl version');
  await copy.click();
  expect(await clipboard()).toBe('baldssl version');

  // Nothing to copy: the button is off.
  await command.fill('  ');
  await expect(copy).toBeDisabled();
  expect(seen.problems).toEqual([]);
});

test('shell syntax is refused before anything runs', async ({ page }) => {
  const seen = watch(page);
  await open(page);
  for (const [command, why] of [
    ['x509 -in ca.crt | head', /\| is shell syntax/],
    ['genpkey -algorithm ED25519 > k.pem', /> is shell syntax/],
    ['x509 -in "$HOME"', /\$ would expand/],
    ['version\nversion', /one command at a time/],
  ] as const) {
    await run(page, command);
    await expect(status(page)).toHaveText(why);
  }
  expect(seen.requests.filter(u => /\.wasm$|try-worker/.test(u))).toEqual([]);
});

test("a certificate's fields are shown as text, not as HTML", async ({
  page,
}) => {
  const seen = watch(page);
  await open(page);
  await page
    .locator('#try-field-commonName')
    .fill('<img src=x onerror=alert(1)>');
  await runIt(page);
  await page.locator('#try-task').selectOption('read-cert');
  await page.locator('#try-field-file').selectOption('ca.crt');
  await page.locator('#try-field-show').selectOption('names');
  await runIt(page);
  await expect(page.locator('#try-stdout')).toHaveText(
    'subject=CN=<img src=x onerror=alert(1)>\n' +
      'issuer=CN=<img src=x onerror=alert(1)>\n',
  );
  await expect(page.locator('img[src="x"]')).toHaveCount(0);
  expect(seen.problems).toEqual([]);
});

test('an invalid option is marked, and nothing runs', async ({ page }) => {
  await open(page);
  await page.locator('#try-field-country').fill('be');
  await expect(page.locator('#try-field-country-error')).toHaveText(
    'two capital letters, such as BE',
  );
  await expect(page.locator('#try-field-country')).toHaveAttribute(
    'aria-invalid',
    'true',
  );
  await expect(page.locator('#try-command')).toHaveValue('');
  await page.locator('#try-run').click();
  await expect(status(page)).toHaveText('Fix the options marked above.');
});

test('a module whose SHA-256 differs is refused', async ({ page }) => {
  await page.route('**/assets/baldssl-*.wasm', route =>
    route.fulfill({
      contentType: 'application/wasm',
      body: Buffer.from(EMPTY_MODULE),
    }),
  );
  const seen = watch(page);
  await open(page);
  await run(page, 'version');
  await expect(status(page)).toHaveText(/refusing to run it/);
  expect(seen.requests.filter(u => u.includes('try-worker'))).toEqual([]);
});

test('the policy holds: no HTML strings in sinks, no other origin, no eval', async ({
  page,
}) => {
  await open(page);
  // What the policy forbids, attempted from the page.
  const refused = await page.evaluate(async () => {
    const attempts: Record<string, () => unknown> = {
      innerHTML: () => {
        document.createElement('div').innerHTML = '<b>x</b>';
      },
      worker: () => new Worker('data:text/javascript,1'),
    };
    const out: Record<string, boolean> = {};
    for (const [name, attempt] of Object.entries(attempts)) {
      try {
        attempt();
        out[name] = false;
      } catch {
        out[name] = true;
      }
    }
    out['fetch'] = await fetch('https://example.com/').then(
      () => false,
      () => true,
    );
    return out;
  });
  expect(refused).toEqual({ innerHTML: true, worker: true, fetch: true });
  // eval is checked in the policy itself: Chromium exempts code run through
  // the DevTools protocol, as page.evaluate is, from the eval restriction.
  const policy = await page
    .locator('meta[http-equiv="Content-Security-Policy"]')
    .getAttribute('content');
  const directives = new Map(
    (policy ?? '').split('; ').map(d => {
      const [name = '', ...values] = d.split(' ');
      return [name, values] as const;
    }),
  );
  expect(directives.get('default-src')).toEqual(["'none'"]);
  expect(directives.get('script-src')).toEqual([
    "'self'",
    "'wasm-unsafe-eval'",
  ]);
  expect(directives.get('connect-src')).toEqual(["'self'"]);
  expect(directives.get('require-trusted-types-for')).toEqual(["'script'"]);
  expect(directives.get('trusted-types')).toEqual(['baldssl-worker']);
});

test('an uploaded file is read by the commands; one too large is refused', async ({
  page,
}) => {
  const seen = watch(page);
  await open(page);
  const note = Buffer.from('a note to hash\n');
  await page.locator('#try-upload').setInputFiles({
    name: 'note.txt',
    mimeType: 'text/plain',
    buffer: note,
  });
  await expect(file(page, 'note.txt')).toContainText('15 bytes');
  await expect(file(page, 'note.txt')).toContainText('added by you');
  await run(page, 'dgst -sha256 note.txt');
  await expect(page.locator('#try-stdout')).toHaveText(
    `SHA2-256(note.txt)= ${createHash('sha256').update(note).digest('hex')}\n`,
  );

  await page.locator('#try-upload').setInputFiles({
    name: 'big.bin',
    mimeType: 'application/octet-stream',
    buffer: Buffer.alloc(MAX_FILE_BYTES + 1),
  });
  await expect(status(page)).toHaveText(
    'Not added: big.bin: larger than 16.0 MiB.',
  );
  await expect(file(page, 'big.bin')).toHaveCount(0);

  await page.getByRole('button', { name: 'Remove all' }).click();
  await expect(page.locator('#try-no-files')).toBeVisible();
  expect(seen.problems).toEqual([]);
});

test('the home page loads under its policy and leads to the page', async ({
  page,
}) => {
  const seen = watch(page);
  await page.goto('./');
  await expect(page.locator('[data-tool-toggle]')).toBeVisible();
  await page.getByRole('link', { name: 'Try it in your browser' }).click();
  await expect(page).toHaveURL(/try\.html$/);
  await page.getByRole('link', { name: 'Try it', exact: true }).click();
  await expect(page).toHaveURL(/try\.html$/);
  expect(seen.problems).toEqual([]);
});
