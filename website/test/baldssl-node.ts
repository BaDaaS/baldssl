#!/usr/bin/env node
// Runs the WASI build of baldssl through the in-memory host of the website
// (src/wasi.ts), with the native command line, so that the native test
// suites run against the host the browser uses:
//
//   BALDSSL_BIN=website/test/baldssl-node.ts cargo test --test golden
//
// Node runs the TypeScript directly, by stripping the types (Node 24 and
// later).
//
// The host sees no real file system. Before the run, every argument that
// names an existing file is copied in, at the path the module resolves it to
// (an absolute path below the root, a relative one from the root, as
// wasi-libc does with its working directory `/`), and the directories that
// hold them exist. After the run, the files the command created or changed
// are copied back. Standard input, output and error, and the exit code, are
// passed through; standard input is read only if the command reads it.
//
// BALDSSL_WASM names the module; target/wasm32-wasip1/release/baldssl.wasm
// by default.

import { readFileSync, readSync, statSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve as resolvePath } from 'node:path';
import { fileURLToPath } from 'node:url';

import { resolve, run } from '../src/wasi.ts';

const ROOT = resolvePath(dirname(fileURLToPath(import.meta.url)), '../..');
const WASM =
  process.env['BALDSSL_WASM'] ??
  join(ROOT, 'target/wasm32-wasip1/release/baldssl.wasm');
/** The descriptor of standard input. */
const STDIN_FD = 0;

type Kind = 'file' | 'dir' | 'other' | 'none';

const kind = (path: string): Kind => {
  try {
    const s = statSync(path);
    return s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other';
  } catch {
    return 'none';
  }
};

const args = process.argv.slice(2);
const files = new Map<string, Uint8Array>();
const dirs = new Set<string>();
// The host path of each file the module may see, by its path in the host.
const disk = new Map<string, string>();
// The directories of absolute arguments, in the host, longest first, so a
// created file is copied back next to the argument it belongs with.
const absoluteDirs: string[] = [];

for (const arg of args) {
  const key = resolve('', isAbsolute(arg) ? arg.slice(1) : arg);
  if (typeof key === 'number' || key === '') {
    continue;
  }
  const onDisk = isAbsolute(arg) ? arg : join(process.cwd(), arg);
  if (kind(onDisk) === 'file') {
    files.set(key, readFileSync(onDisk));
    disk.set(key, onDisk);
  } else if (kind(onDisk) === 'dir') {
    dirs.add(key);
  }
  // Every ancestor that exists, so that outputs can be created there.
  let parent = key;
  let parentOnDisk = onDisk;
  while (parent.includes('/')) {
    parent = parent.slice(0, parent.lastIndexOf('/'));
    parentOnDisk = dirname(parentOnDisk);
    if (kind(parentOnDisk) !== 'dir') {
      break;
    }
    dirs.add(parent);
    if (isAbsolute(arg)) {
      absoluteDirs.push(parent);
    }
  }
}
absoluteDirs.sort((a, b) => b.length - a.length);

const toDisk = (key: string): string =>
  disk.get(key) ??
  (absoluteDirs.some(d => key.startsWith(`${d}/`))
    ? `/${key}`
    : join(process.cwd(), key));

/** At most `max` bytes of standard input; none at its end. */
const stdin = (max: number): Uint8Array => {
  const buf = Buffer.alloc(max);
  for (;;) {
    try {
      return buf.subarray(0, readSync(STDIN_FD, buf, 0, max, null));
    } catch (e) {
      // EAGAIN: a non-blocking input with nothing yet, so try again.
      // Anything else (a closed descriptor): the end, as of /dev/null.
      if ((e as NodeJS.ErrnoException).code !== 'EAGAIN') {
        return buf.subarray(0, 0);
      }
    }
  }
};

const module = await WebAssembly.compile(readFileSync(WASM));
const result = await run(module, { args, files, dirs, stdin });

for (const [key, bytes] of result.files) {
  const before = files.get(key);
  if (!before || Buffer.compare(before, bytes) !== 0) {
    writeFileSync(toDisk(key), bytes);
  }
}
process.stdout.write(result.stdout);
process.stderr.write(result.stderr);
process.exitCode = result.exitCode;
