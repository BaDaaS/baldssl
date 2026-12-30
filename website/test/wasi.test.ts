// The properties of the in-memory WASI host (src/wasi.ts), each as a test:
// the imports call a real WebAssembly.Memory, and the end-to-end cases run
// the WASI build of baldssl (BALDSSL_WASM, or the release build).
//
// Run with `node --test website/test/wasi.test.ts` (`make test-wasi-js`).

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  Errno,
  Host,
  IMPORTS,
  MAX_FILE_BYTES,
  MAX_OPEN_FILES,
  RANDOM_CHUNK,
  resolve,
  run,
  type RunOptions,
  type Wasi,
} from '../src/wasi.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '../..');
const WASM =
  process.env['BALDSSL_WASM'] ??
  join(ROOT, 'target/wasm32-wasip1/release/baldssl.wasm');

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Where the tests put what they pass to the host, in its first page: apart,
// so that no two overlap.
/** An iovec table, of one entry (8 bytes). */
const IOVEC_AT = 256;
/** The count of bytes written or read (a u32). */
const COUNT_AT = 264;
/** The descriptor path_open gives (a u32), or a clock reading (a u64). */
const RESULT_AT = 512;
/** A path. */
const NAME_AT = 1024;
/** A buffer to write. */
const DATA_AT = 4096;
/** One iovec, as `write` passes. */
const ONE_IOVEC = 1;
/** An address inside the page, for the argument a case does not test. */
const IN_RANGE = 0;
/** A one-byte path, for the case that tests the descriptor pointer. */
const ONE_BYTE = 1;
/** Bytes before the end of the memory, for an iovec that runs past it. */
const NEAR_END = 2;
/** The offset of `buf_len` in an iovec. */
const IOVEC_LEN = 4;

/** One page of WebAssembly memory. */
const PAGE = 1;
/** Pages to add for the large random_get. */
const EXTRA_PAGES = 4;
/** The largest u32: where `ptr + len` would wrap in 32-bit arithmetic. */
const U32_MAX = 0xffffffff;

// path_open's arguments (WASI preview 1): `oflags` bits and `rights` bits.
const CREAT = 1;
const DIRECTORY = 2;
const EXCL = 4;
const TRUNC = 8;
const READ = 1n << 1n;
const WRITE = 1n << 6n;
/** The preopened root. */
const ROOT_FD = 3;
/** No `dirflags`, `fdflags`, or inherited rights. */
const NONE = 0;
const NO_RIGHTS = 0n;

/** Standard input, output, and a descriptor nothing opened. */
const STDIN = 0;
const STDOUT = 1;
const UNOPENED = 99;
/** WASI's clock identifiers. */
const REALTIME = 0;
const MONOTONIC = 1;
const PROCESS_CPUTIME = 2;
const THREAD_CPUTIME = 3;

/** The randomized cases of the resolve property. */
const CASES = 2000;
/** The most segments of a random path. */
const MAX_SEGMENTS = 8;
/** A fill byte different from what any source writes. */
const UNTOUCHED = 7;
const FILLED = 0xab;
/** The tail of the large random_get, after three full chunks. */
const TAIL = 3392;
const FULL_CHUNKS = 3;
/** A write, in bytes, for filling the caps. */
const CHUNK = 32768;
/** Beyond the descriptor cap, by this many. */
const OVER = 4;
/** A clock reading, in nanoseconds. */
const SOME_NANOS = 1764000000123456789n;
const SOME_TICKS = 42n;
/** The length of a test key name, padded. */
const NAME_LEN = 8;
/** The tag of a DER SEQUENCE (X.690 section 8.9), a certificate's first byte. */
const DER_SEQUENCE = 0x30;
/** Exit codes: success, and baldssl's failure (OpenSSL's `1`). */
const OK = 0;
const FAILED = 1;
/** baldssl's exit code when an input file does not exist, as OpenSSL's. */
const NO_SUCH_FILE = 2;

interface Setup {
  host: Host;
  wasi: Wasi;
  memory: WebAssembly.Memory;
}

/** A host over one fresh page, and its imports. */
const setup = (options: Partial<RunOptions> = {}): Setup => {
  const host = new Host({ args: [], ...options });
  const memory = new WebAssembly.Memory({ initial: PAGE });
  host.memory = memory;
  return { host, wasi: host.imports(), memory };
};

const bytesOf = (memory: WebAssembly.Memory): Uint8Array =>
  new Uint8Array(memory.buffer);
const u32 = (memory: WebAssembly.Memory, ptr: number): number =>
  new DataView(memory.buffer).getUint32(ptr, true);

interface OpenOptions {
  oflags?: number;
  rights?: bigint;
  fdflags?: number;
}

/** path_open of `name` in the root: its errno and the descriptor. */
const open = (
  { wasi, memory }: Setup,
  name: string | Uint8Array,
  { oflags = NONE, rights = READ | WRITE, fdflags = NONE }: OpenOptions = {},
): [number, number] => {
  const bytes = typeof name === 'string' ? encoder.encode(name) : name;
  bytesOf(memory).set(bytes, NAME_AT);
  const errno = wasi.path_open(
    ROOT_FD,
    NONE,
    NAME_AT,
    bytes.length,
    oflags,
    rights,
    NO_RIGHTS,
    fdflags,
    RESULT_AT,
  );
  return [errno, u32(memory, RESULT_AT)];
};

/** fd_write of `bytes` to `fd` through one iovec: errno and count. */
const write = (
  { wasi, memory }: Setup,
  fd: number,
  bytes: Uint8Array,
): [number, number] => {
  bytesOf(memory).set(bytes, DATA_AT);
  const iov = new DataView(memory.buffer);
  iov.setUint32(IOVEC_AT, DATA_AT, true);
  iov.setUint32(IOVEC_AT + IOVEC_LEN, bytes.length, true);
  return [
    wasi.fd_write(fd, IOVEC_AT, ONE_IOVEC, COUNT_AT),
    u32(memory, COUNT_AT),
  ];
};

// mulberry32 (Tommy Ettinger's generator, public domain,
// https://gist.github.com/tommyettinger/46a874533244883189143505d203312c):
// deterministic, so a failing case replays from its seed.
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

const pick = <T>(random: () => number, items: readonly T[]): T => {
  const item = items[Math.floor(random() * items.length)];
  assert.ok(item !== undefined);
  return item;
};

test('resolve: no path leaves the root', () => {
  // The model: a stack of segments, where `..` on an empty stack escapes,
  // and so does an absolute path: the module only names paths relative to
  // the root, as wasi-libc gives them.
  const segments = ['a', 'b', '.', '..', '', 'c.pem'];
  for (let seed = 1; seed <= CASES; seed++) {
    const random = generator(seed);
    const length = 1 + Math.floor(random() * MAX_SEGMENTS);
    const parts = Array.from({ length }, () => pick(random, segments));
    const path = parts.join('/');
    const stack: string[] = [];
    let escapes = path.startsWith('/');
    for (const s of escapes ? [] : parts) {
      if (s === '..') {
        if (stack.length === 0) {
          escapes = true;
          break;
        }
        stack.pop();
      } else if (s !== '' && s !== '.') {
        stack.push(s);
      }
    }
    const got = resolve('', path);
    if (escapes) {
      assert.equal(got, Errno.NOTCAPABLE, `seed ${seed}: ${path}`);
    } else {
      assert.equal(got, stack.join('/'), `seed ${seed}: ${path}`);
    }
  }
  assert.equal(resolve('', '/etc/passwd'), Errno.NOTCAPABLE);
  assert.equal(resolve('d', '../../x'), Errno.NOTCAPABLE);
  assert.equal(resolve('d', '../x'), 'x');
});

test('path_open: names', () => {
  const s = setup({ files: new Map([['a.pem', encoder.encode('x')]]) });
  assert.equal(open(s, 'a.pem')[0], Errno.SUCCESS);
  assert.equal(open(s, 'missing.pem')[0], Errno.NOENT);
  assert.equal(open(s, '../a.pem')[0], Errno.NOTCAPABLE);
  assert.equal(open(s, '/a.pem')[0], Errno.NOTCAPABLE);
  // Not UTF-8 (a lone continuation byte), and a NUL inside a name.
  const LONE_CONTINUATION = 0x80;
  const LETTER_A = 0x61;
  assert.equal(
    open(s, new Uint8Array([LONE_CONTINUATION, LETTER_A]))[0],
    Errno.ILSEQ,
  );
  assert.equal(open(s, 'a\0.pem')[0], Errno.INVAL);
  // Creating needs the directory to exist; the root does.
  assert.equal(open(s, 'new.pem', { oflags: CREAT })[0], Errno.SUCCESS);
  assert.equal(open(s, 'no/new.pem', { oflags: CREAT })[0], Errno.NOENT);
  assert.equal(open(s, 'a.pem', { oflags: CREAT | EXCL })[0], Errno.EXIST);
  assert.equal(open(s, '.', { oflags: CREAT })[0], Errno.ISDIR);
  assert.equal(open(s, 'a.pem', { oflags: DIRECTORY })[0], Errno.NOTDIR);
  assert.equal(open(s, '.', { oflags: DIRECTORY })[0], Errno.SUCCESS);
});

/** The offset of `filetype` and of `size` in a `filestat`. */
const FILESTAT_FILETYPE = 16;
const FILESTAT_SIZE = 32;
/** File types: a directory and a regular file. */
const DIRECTORY_TYPE = 3;
const REGULAR_TYPE = 4;

/** path_filestat_get of `name` in the root: errno, file type and size. */
const stat = (
  { wasi, memory }: Setup,
  name: string,
): [number, number, bigint] => {
  const bytes = encoder.encode(name);
  bytesOf(memory).set(bytes, NAME_AT);
  const errno = wasi.path_filestat_get(
    ROOT_FD,
    NONE,
    NAME_AT,
    bytes.length,
    RESULT_AT,
  );
  const view = new DataView(memory.buffer);
  return [
    errno,
    view.getUint8(RESULT_AT + FILESTAT_FILETYPE),
    view.getBigUint64(RESULT_AT + FILESTAT_SIZE, true),
  ];
};

test('path_filestat_get: files, directories, and names that are neither', () => {
  const s = setup({
    files: new Map([['certs/a.0', encoder.encode('xyz')]]),
    dirs: ['certs'],
  });
  assert.deepEqual(stat(s, 'certs/a.0'), [Errno.SUCCESS, REGULAR_TYPE, 3n]);
  assert.deepEqual(stat(s, 'certs').slice(0, 2), [
    Errno.SUCCESS,
    DIRECTORY_TYPE,
  ]);
  assert.deepEqual(stat(s, '.').slice(0, 2), [Errno.SUCCESS, DIRECTORY_TYPE]);
  assert.equal(stat(s, 'certs/a.1')[0], Errno.NOENT);
  assert.equal(stat(s, '../a.0')[0], Errno.NOTCAPABLE);
  assert.equal(stat(s, 'a\0')[0], Errno.INVAL);
});

test('path_open: rights decide what a descriptor may do', () => {
  const s = setup({ files: new Map([['a.pem', encoder.encode('x')]]) });
  const [, readOnly] = open(s, 'a.pem', { rights: READ });
  assert.equal(write(s, readOnly, encoder.encode('y'))[0], Errno.BADF);
  const [, writeOnly] = open(s, 'a.pem', { oflags: TRUNC, rights: WRITE });
  assert.equal(write(s, writeOnly, encoder.encode('yz'))[0], Errno.SUCCESS);
  assert.deepEqual(s.host.files.get('a.pem')?.bytes(), encoder.encode('yz'));
  // Standard input is not written, and the preopen is never closed.
  assert.equal(write(s, STDIN, encoder.encode('y'))[0], Errno.BADF);
  assert.equal(s.wasi.fd_close(ROOT_FD), Errno.BADF);
  assert.equal(s.wasi.fd_close(UNOPENED), Errno.BADF);
});

test('every pointer is checked: out of range is EFAULT, never a throw', () => {
  const s = setup({ files: new Map([['a.pem', encoder.encode('x')]]) });
  const { wasi, memory, host } = s;
  const end = memory.buffer.byteLength;
  const LEN = 16;
  for (const ptr of [end - ONE_BYTE, end, U32_MAX]) {
    const calls: [string, () => number][] = [
      ['args_sizes_get', () => wasi.args_sizes_get(ptr, IN_RANGE)],
      ['args_get', () => wasi.args_get(ptr, IN_RANGE)],
      ['environ_sizes_get', () => wasi.environ_sizes_get(IN_RANGE, ptr)],
      ['clock_time_get', () => wasi.clock_time_get(REALTIME, 0n, ptr)],
      ['random_get', () => wasi.random_get(ptr, LEN)],
      ['fd_write', () => wasi.fd_write(STDOUT, ptr, ONE_IOVEC, IN_RANGE)],
      ['fd_read', () => wasi.fd_read(STDIN, ptr, ONE_IOVEC, IN_RANGE)],
      ['fd_fdstat_get', () => wasi.fd_fdstat_get(STDOUT, ptr)],
      ['fd_filestat_get', () => wasi.fd_filestat_get(STDOUT, ptr)],
      ['fd_prestat_get', () => wasi.fd_prestat_get(ROOT_FD, ptr)],
      [
        'fd_prestat_dir_name',
        () => wasi.fd_prestat_dir_name(ROOT_FD, ptr, NAME_LEN),
      ],
      [
        'path_filestat_get (path)',
        () => wasi.path_filestat_get(ROOT_FD, NONE, ptr, NAME_LEN, IN_RANGE),
      ],
      [
        'path_filestat_get (filestat)',
        () => wasi.path_filestat_get(ROOT_FD, NONE, IN_RANGE, ONE_BYTE, ptr),
      ],
      [
        'path_open (path)',
        () =>
          wasi.path_open(
            ROOT_FD,
            NONE,
            ptr,
            NAME_LEN,
            NONE,
            READ,
            NO_RIGHTS,
            NONE,
            IN_RANGE,
          ),
      ],
      [
        'path_open (fd)',
        () =>
          wasi.path_open(
            ROOT_FD,
            NONE,
            IN_RANGE,
            ONE_BYTE,
            NONE,
            READ,
            NO_RIGHTS,
            NONE,
            ptr,
          ),
      ],
    ];
    for (const [name, call] of calls) {
      assert.equal(call(), Errno.FAULT, `${name} at ${ptr}`);
    }
  }
  // An iovec whose buffer is out of range, inside an in-range table.
  const iov = new DataView(memory.buffer);
  iov.setUint32(IOVEC_AT, end - NEAR_END, true);
  iov.setUint32(IOVEC_AT + IOVEC_LEN, LEN, true);
  assert.equal(
    wasi.fd_write(STDOUT, IOVEC_AT, ONE_IOVEC, COUNT_AT),
    Errno.FAULT,
  );
  assert.equal(host.stdout.length, 0);
});

test('random_get: crypto.getRandomValues in chunks of at most 65536', () => {
  const lengths: number[] = [];
  const { wasi, memory } = setup({
    getRandomValues: view => {
      lengths.push(view.length);
      view.fill(FILLED);
    },
  });
  memory.grow(EXTRA_PAGES);
  const n = FULL_CHUNKS * RANDOM_CHUNK + TAIL;
  assert.equal(wasi.random_get(IN_RANGE, n), Errno.SUCCESS);
  assert.deepEqual(lengths, [RANDOM_CHUNK, RANDOM_CHUNK, RANDOM_CHUNK, TAIL]);
  assert.ok(
    bytesOf(memory)
      .subarray(IN_RANGE, n)
      .every(b => b === FILLED),
  );
  // The default source is Web Crypto's.
  const real = setup();
  const KEY = 32;
  assert.equal(real.wasi.random_get(IN_RANGE, KEY), Errno.SUCCESS);
  assert.ok(
    bytesOf(real.memory)
      .subarray(IN_RANGE, KEY)
      .some(b => b !== 0),
  );
});

test('random_get: no getRandomValues is ENOSYS, and the buffer is untouched', () => {
  const { wasi, memory } = setup({ getRandomValues: null });
  const KEY = 32;
  bytesOf(memory).fill(UNTOUCHED, IN_RANGE, KEY);
  assert.equal(wasi.random_get(IN_RANGE, KEY), Errno.NOSYS);
  assert.ok(
    bytesOf(memory)
      .subarray(IN_RANGE, KEY)
      .every(b => b === UNTOUCHED),
  );
});

test('limits: file size, output size and open descriptors', () => {
  const s = setup();
  const [, fd] = open(s, 'big', { oflags: CREAT, rights: WRITE });
  const chunk = new Uint8Array(CHUNK);
  let errno: number = Errno.SUCCESS;
  while (errno === Errno.SUCCESS) {
    [errno] = write(s, fd, chunk);
  }
  assert.equal(errno, Errno.FBIG);
  assert.ok((s.host.files.get('big')?.length ?? 0) <= MAX_FILE_BYTES);
  errno = Errno.SUCCESS;
  while (errno === Errno.SUCCESS) {
    [errno] = write(s, STDOUT, chunk);
  }
  assert.equal(errno, Errno.FBIG);
  assert.ok(s.host.stdout.length + s.host.stderr.length <= MAX_FILE_BYTES);

  const many = setup({ files: new Map([['a', new Uint8Array(1)]]) });
  let last: number = Errno.SUCCESS;
  for (let i = 0; i < MAX_OPEN_FILES + OVER && last === Errno.SUCCESS; i++) {
    [last] = open(many, 'a');
  }
  assert.equal(last, Errno.MFILE);
  assert.equal(many.host.fds.size, MAX_OPEN_FILES);
});

test('clock_time_get: the given clocks, nanoseconds, and no others', () => {
  const { wasi, memory } = setup({
    realtime: () => SOME_NANOS,
    monotonic: () => SOME_TICKS,
  });
  const reading = () =>
    new DataView(memory.buffer).getBigUint64(RESULT_AT, true);
  assert.equal(wasi.clock_time_get(REALTIME, 0n, RESULT_AT), Errno.SUCCESS);
  assert.equal(reading(), SOME_NANOS);
  assert.equal(wasi.clock_time_get(MONOTONIC, 0n, RESULT_AT), Errno.SUCCESS);
  assert.equal(reading(), SOME_TICKS);
  assert.equal(
    wasi.clock_time_get(PROCESS_CPUTIME, 0n, RESULT_AT),
    Errno.INVAL,
  );
  assert.equal(wasi.clock_time_get(THREAD_CPUTIME, 0n, RESULT_AT), Errno.INVAL);
});

// End to end, with the WASI build of baldssl.

const module = await WebAssembly.compile(readFileSync(WASM));

test('the module imports exactly the calls the host implements', () => {
  const imported = WebAssembly.Module.imports(module).map(i => {
    assert.equal(i.module, 'wasi_snapshot_preview1');
    assert.equal(i.kind, 'function');
    return i.name;
  });
  assert.deepEqual([...imported].sort(), [...IMPORTS].sort());
  assert.deepEqual(
    Object.keys(new Host({ args: [] }).imports()).sort(),
    [...IMPORTS].sort(),
  );
});

const text = (bytes: Uint8Array | undefined): string =>
  decoder.decode(bytes ?? new Uint8Array(0));

test('a certificate, from nothing, as the page makes it', async () => {
  const made = await run(module, {
    args: [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-noenc',
      '-keyout',
      'key.pem',
      '-out',
      'cert.crt',
      '-days',
      '30',
      '-subj',
      '/CN=example.com',
    ],
  });
  assert.equal(made.exitCode, OK, text(made.stderr));
  assert.match(
    text(made.files.get('key.pem')),
    /^-----BEGIN PRIVATE KEY-----\n/,
  );
  const shown = await run(module, {
    args: ['x509', '-in', 'cert.crt', '-noout', '-subject'],
    files: made.files,
  });
  assert.equal(shown.exitCode, OK);
  assert.equal(text(shown.stdout), 'subject=CN=example.com\n');
  // Nothing is written but what the command names.
  assert.deepEqual([...made.files.keys()].sort(), ['cert.crt', 'key.pem']);
});

test('edge cases: empty input, binary DER, Unicode names', async () => {
  const empty = await run(module, {
    args: ['x509', '-in', 'empty.crt', '-noout'],
    files: new Map([['empty.crt', new Uint8Array(0)]]),
  });
  assert.equal(empty.exitCode, FAILED);
  assert.equal(empty.stdout.length, 0);

  const made = await run(module, {
    args: [
      'req',
      '-x509',
      '-newkey',
      'ed25519',
      '-noenc',
      '-keyout',
      'clé.pem',
      '-out',
      'certificat-ü.crt',
      '-subj',
      '/CN=t',
    ],
  });
  assert.equal(made.exitCode, OK, text(made.stderr));
  assert.ok(made.files.has('clé.pem') && made.files.has('certificat-ü.crt'));
  const der = await run(module, {
    args: [
      'x509',
      '-in',
      'certificat-ü.crt',
      '-outform',
      'DER',
      '-out',
      'c.der',
    ],
    files: made.files,
  });
  assert.equal(der.exitCode, OK);
  assert.equal(der.files.get('c.der')?.[0], DER_SEQUENCE);
  const back = await run(module, {
    args: ['x509', '-in', 'c.der', '-inform', 'DER'],
    files: der.files,
  });
  assert.equal(back.exitCode, OK);
  assert.deepEqual(back.stdout, made.files.get('certificat-ü.crt'));
});

test('the command line cannot reach outside the in-memory files', async () => {
  const up = await run(module, {
    args: ['x509', '-in', '../../etc/passwd', '-noout'],
  });
  assert.equal(up.exitCode, FAILED);
  assert.match(text(up.stderr), /Capabilities insufficient/);
  const absolute = await run(module, {
    args: ['x509', '-in', '/etc/passwd', '-noout'],
  });
  assert.equal(absolute.exitCode, NO_SUCH_FILE);
  assert.deepEqual([...absolute.files.keys()], []);
});

test('no randomness: key generation fails, it does not fall back', async () => {
  const out = await run(module, {
    args: ['genpkey', '-algorithm', 'ED25519', '-out', 'k.pem'],
    getRandomValues: null,
  });
  assert.equal(out.exitCode, FAILED);
  assert.match(text(out.stderr), /random source failed/);
  assert.ok(!out.files.has('k.pem'));
  // A command that needs no randomness still runs.
  const version = await run(module, {
    args: ['version'],
    getRandomValues: null,
  });
  assert.equal(version.exitCode, OK);
});

test('an argument with a NUL is refused, not cut short', async () => {
  assert.throws(() => new Host({ args: ['-in', 'a\0b'] }), TypeError);
  await assert.rejects(run(module, { args: ['version\0x'] }), TypeError);
});
