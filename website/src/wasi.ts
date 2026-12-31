// An in-memory host for the WASI build of baldssl (wasm32-wasip1), for the
// browser and for Node, with no dependency.
//
// It implements exactly the wasi_snapshot_preview1 calls the binary imports
// (the `Wasi` interface below). A module that imports anything else fails to
// instantiate: nothing is stubbed. Each call, structure, flag and error
// number (errno) is the one of the WASI preview 1 specification,
// https://github.com/WebAssembly/WASI/blob/wasi-0.1/preview1/docs.md
// (cited below as "preview 1").
//
// The module sees one preopened directory, `/`, backed by a Map from paths
// to bytes, and nothing else:
//
// - Paths are resolved here, segment by segment. `.` is skipped, `..` pops
//   a segment and fails with ENOTCAPABLE at the root, and an absolute path
//   fails with ENOTCAPABLE, so no path leaves the root. A name that is not
//   UTF-8 fails with EILSEQ. There are no symbolic links and no real file
//   system.
// - Every pointer and length the module passes is checked against its
//   memory before it is used; a range outside it fails with EFAULT rather
//   than throwing in JavaScript.
// - random_get fills the buffer with crypto.getRandomValues, at most
//   RANDOM_CHUNK bytes per call. Without it the call fails with ENOSYS and
//   the command reports the failure: there is no fallback to a weaker
//   source.
// - Each file, and standard output and standard error together, are capped
//   at MAX_FILE_BYTES (EFBIG), and at most MAX_OPEN_FILES descriptors are
//   open at once (EMFILE).
//
// Every multi-byte integer the calls exchange is little-endian, as
// WebAssembly memory is (preview 1, "Representation").

/** The error numbers this host returns (preview 1, `errno`, a `u16`). */
export const Errno = Object.freeze({
  SUCCESS: 0,
  BADF: 8,
  EXIST: 20,
  FAULT: 21,
  FBIG: 22,
  ILSEQ: 25,
  INVAL: 28,
  ISDIR: 31,
  MFILE: 33,
  NOENT: 44,
  NOSYS: 52,
  NOTDIR: 54,
  NOTCAPABLE: 76,
} as const);
/** One of the error numbers above. */
export type Errno = (typeof Errno)[keyof typeof Errno];

/** File types (preview 1, `filetype`, a `u8`). */
const Filetype = Object.freeze({
  CHARACTER_DEVICE: 2,
  DIRECTORY: 3,
  REGULAR_FILE: 4,
} as const);
type Filetype = (typeof Filetype)[keyof typeof Filetype];

/** Clocks (preview 1, `clockid`, a `u32`). */
const Clock = Object.freeze({ REALTIME: 0, MONOTONIC: 1 } as const);

/** `oflags` bits of path_open (preview 1, a `u16`). */
const Oflags = Object.freeze({
  CREAT: 1 << 0,
  DIRECTORY: 1 << 1,
  EXCL: 1 << 2,
  TRUNC: 1 << 3,
} as const);
/** `fdflags` bit (preview 1, a `u16`): writes go to the end of the file. */
const FDFLAGS_APPEND = 1 << 0;
/** `rights` bits (preview 1, a `u64`): bit 1 `fd_read`, bit 6 `fd_write`. */
const RIGHT_FD_READ = 1n << 1n;
const RIGHT_FD_WRITE = 1n << 6n;
/** The width of `rights`, in bits. */
const RIGHTS_BITS = 64;
/** Every right, for the descriptors this host opens itself. */
const ALL_RIGHTS = (1n << BigInt(RIGHTS_BITS)) - 1n;
/** `preopentype` (preview 1, a `u8`): a directory. */
const PREOPENTYPE_DIR = 0;

/**
 * The offset of a lone result (a `size`, an `fd`, a `timestamp`) in the
 * buffer the module gives for it.
 */
const RESULT = 0;
/** The fields of a structure this host does not fill. */
const UNSET = 0;
/** The hard links of a file: each has exactly its one name. */
const LINKS = 1n;
/** No `fdflags`. */
const NO_FDFLAGS = 0;
/** The exit code of a command that returns without calling proc_exit. */
const EXIT_SUCCESS = 0;

/**
 * The unsigned value of an `i32`: the WebAssembly JavaScript API gives
 * every `i32` as a signed number, and pointers and lengths are `u32`.
 */
const toU32 = (n: number): number => n >>> 0;

/** The size of a `u32` (`size`, a pointer, an `fd`), in bytes. */
const U32_BYTES = 4;
/** The size of a `u64` (`timestamp`, `filesize`), in bytes. */
const U64_BYTES = 8;

/** `ciovec` and `iovec` (preview 1): `buf: u32` at 0, `buf_len: u32` at 4. */
const Iovec = Object.freeze({ BUF: 0, LEN: 4, SIZE: 8 } as const);
/**
 * `fdstat` (preview 1): `fs_filetype: u8` at 0, `fs_flags: u16` at 2,
 * `fs_rights_base: u64` at 8, `fs_rights_inheriting: u64` at 16.
 */
const Fdstat = Object.freeze({
  FILETYPE: 0,
  FLAGS: 2,
  RIGHTS_BASE: 8,
  RIGHTS_INHERITING: 16,
  SIZE: 24,
} as const);
/**
 * `filestat` (preview 1): `dev: u64` at 0, `ino: u64` at 8,
 * `filetype: u8` at 16, `nlink: u64` at 24, `size: u64` at 32, and the three
 * `timestamp`s at 40, 48 and 56, left at zero here.
 */
const Filestat = Object.freeze({
  FILETYPE: 16,
  NLINK: 24,
  FILE_SIZE: 32,
  SIZE: 64,
} as const);
/** `prestat` (preview 1): the tag `u8` at 0, `pr_name_len: u32` at 4. */
const Prestat = Object.freeze({ TAG: 0, NAME_LEN: 4, SIZE: 8 } as const);

/** Bytes in a mebibyte. */
const MIB = 1024 * 1024;
/** The largest file, and the largest standard output plus error, in bytes. */
export const MAX_FILE_BYTES = 16 * MIB;
/** The most descriptors open at once, the standard ones included. */
export const MAX_OPEN_FILES = 64;
/**
 * The most bytes one crypto.getRandomValues call fills: larger calls throw
 * a QuotaExceededError (Web Crypto, "getRandomValues",
 * https://w3c.github.io/webcrypto/#Crypto-method-getRandomValues).
 */
export const RANDOM_CHUNK = 65536;
/** The first capacity of a growing buffer, in bytes. */
const MIN_CAPACITY = 16;
/** How a full buffer grows: doubling keeps appends amortized linear. */
const GROWTH_FACTOR = 2;

/** Nanoseconds per millisecond, for the clocks JavaScript gives. */
const NANOS_PER_MILLI = 1_000_000;
/**
 * The exit code of a trap: 128 + SIGABRT (6), what a Unix shell reports for
 * a process that aborts.
 */
export const TRAP_EXIT_CODE = 128 + 6;

/** The standard descriptors, and the one preopened directory after them. */
const Fd = Object.freeze({
  STDIN: 0,
  STDOUT: 1,
  STDERR: 2,
  PREOPEN: 3,
} as const);
/** Its name, as fd_prestat_dir_name gives it. */
const PREOPEN_NAME = new TextEncoder().encode('/');
/** The program name, argv[0]. */
const PROGRAM = 'baldssl';
/** The terminator of each argument string. */
const NUL = '\0';

/** A pointer into the module's memory, or a length (a `u32`). */
type Ptr = number;

/**
 * The calls this host implements, as the module calls them: an `i32` is a
 * number, an `i64` a bigint (the WebAssembly JavaScript API).
 */
export interface Wasi {
  args_get(argv: Ptr, buf: Ptr): Errno;
  args_sizes_get(argc: Ptr, size: Ptr): Errno;
  clock_time_get(id: number, precision: bigint, out: Ptr): Errno;
  environ_get(environ: Ptr, buf: Ptr): Errno;
  environ_sizes_get(count: Ptr, size: Ptr): Errno;
  fd_close(fd: number): Errno;
  fd_fdstat_get(fd: number, out: Ptr): Errno;
  fd_filestat_get(fd: number, out: Ptr): Errno;
  fd_prestat_dir_name(fd: number, path: Ptr, len: Ptr): Errno;
  fd_prestat_get(fd: number, out: Ptr): Errno;
  fd_read(fd: number, iovs: Ptr, iovsLen: Ptr, nread: Ptr): Errno;
  fd_write(fd: number, iovs: Ptr, iovsLen: Ptr, nwritten: Ptr): Errno;
  path_open(
    fd: number,
    dirflags: number,
    path: Ptr,
    pathLen: Ptr,
    oflags: number,
    rightsBase: bigint,
    rightsInheriting: bigint,
    fdflags: number,
    out: Ptr,
  ): Errno;
  path_filestat_get(
    fd: number,
    flags: number,
    path: Ptr,
    pathLen: Ptr,
    out: Ptr,
  ): Errno;
  proc_exit(code: number): never;
  random_get(buf: Ptr, len: Ptr): Errno;
}

/** The names of the calls, one per member of `Wasi`, checked by the type. */
const CALLS: Readonly<Record<keyof Wasi, true>> = Object.freeze({
  args_get: true,
  args_sizes_get: true,
  clock_time_get: true,
  environ_get: true,
  environ_sizes_get: true,
  fd_close: true,
  fd_fdstat_get: true,
  fd_filestat_get: true,
  fd_prestat_dir_name: true,
  fd_prestat_get: true,
  fd_read: true,
  fd_write: true,
  path_open: true,
  path_filestat_get: true,
  proc_exit: true,
  random_get: true,
});
/** The calls this host implements: exactly those the binary imports. */
export const IMPORTS: readonly (keyof Wasi)[] = Object.freeze(
  Object.keys(CALLS) as (keyof Wasi)[],
);

/** Standard input: its bytes, or a reader called only when it is read. */
export type Stdin = Uint8Array | ((max: number) => Uint8Array);

/** What a run takes. */
export interface RunOptions {
  /** The arguments after the program name. */
  args: readonly string[];
  /**
   * The files, by path from the root without a leading `/` (`key.pem`,
   * `dir/cert.crt`).
   */
  files?: ReadonlyMap<string, Uint8Array>;
  /** Directories besides the root; a file is only created in one. */
  dirs?: Iterable<string>;
  /** Standard input; empty by default. */
  stdin?: Stdin;
  /**
   * The source of randomness, crypto.getRandomValues by default. It fills a
   * view of the module's memory, a plain ArrayBuffer: getRandomValues
   * refuses a SharedArrayBuffer.
   */
  getRandomValues?: ((view: Uint8Array<ArrayBuffer>) => void) | null;
  /** The wall clock, in nanoseconds since the Unix epoch. */
  realtime?: () => bigint;
  /** A monotonic clock, in nanoseconds. */
  monotonic?: () => bigint;
}

/** What a run gives. */
export interface Outcome {
  exitCode: number;
  stdout: Uint8Array<ArrayBuffer>;
  stderr: Uint8Array<ArrayBuffer>;
  /** The input files as the command left them, and those it created. */
  files: Map<string, Uint8Array<ArrayBuffer>>;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

/** Thrown by proc_exit to unwind the module with its exit code. */
class Exit {
  readonly code: number;

  constructor(code: number) {
    this.code = code;
  }
}

/** A byte buffer that grows, up to MAX_FILE_BYTES. */
export class Bytes {
  private data: Uint8Array<ArrayBuffer>;
  length: number;

  constructor(initial: Uint8Array = new Uint8Array(0)) {
    this.data = new Uint8Array(Math.max(MIN_CAPACITY, initial.length));
    this.data.set(initial);
    this.length = initial.length;
  }

  /** Writes `chunk` at `offset`; false if that would pass the cap. */
  writeAt(offset: number, chunk: Uint8Array): boolean {
    const end = offset + chunk.length;
    if (end > MAX_FILE_BYTES) {
      return false;
    }
    if (end > this.data.length) {
      const grown = new Uint8Array(
        Math.min(
          MAX_FILE_BYTES,
          Math.max(end, this.data.length * GROWTH_FACTOR),
        ),
      );
      grown.set(this.data.subarray(0, this.length));
      this.data = grown;
    }
    this.data.set(chunk, offset);
    this.length = Math.max(this.length, end);
    return true;
  }

  /** A copy of the contents. */
  bytes(): Uint8Array<ArrayBuffer> {
    return this.data.slice(0, this.length);
  }
}

/**
 * Resolves `relative` against the directory `base` (both without a leading
 * `/`), or gives ENOTCAPABLE for a path that is absolute or would leave the
 * root.
 */
export function resolve(base: string, relative: string): string | Errno {
  if (relative.startsWith('/')) {
    return Errno.NOTCAPABLE;
  }
  const parts = base === '' ? [] : base.split('/');
  for (const segment of relative.split('/')) {
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      if (parts.length === 0) {
        return Errno.NOTCAPABLE;
      }
      parts.pop();
    } else {
      parts.push(segment);
    }
  }
  return parts.join('/');
}

/** The directory holding `path`, `''` for the root. */
const parentOf = (path: string): string => {
  const i = path.lastIndexOf('/');
  return i < 0 ? '' : path.slice(0, i);
};

/** The exports a WASI command has (preview 1, "Modules"). */
const commandExports = (
  instance: WebAssembly.Instance,
): { memory: WebAssembly.Memory; start: () => void } => {
  const { memory, _start: start } = instance.exports;
  if (!(memory instanceof WebAssembly.Memory) || typeof start !== 'function') {
    throw new TypeError('not a WASI command: no memory or no _start');
  }
  return { memory, start: start as () => void };
};

/** Runs the WASI module `module` as `baldssl <args...>`. */
export async function run(
  module: WebAssembly.Module,
  options: RunOptions,
): Promise<Outcome> {
  const host = new Host(options);
  const instance = await WebAssembly.instantiate(module, {
    wasi_snapshot_preview1: { ...host.imports() },
  });
  const { memory, start } = commandExports(instance);
  host.memory = memory;
  let exitCode = EXIT_SUCCESS;
  try {
    start();
  } catch (e) {
    if (e instanceof Exit) {
      exitCode = e.code;
    } else if (e instanceof WebAssembly.RuntimeError) {
      host.appendOutput(Fd.STDERR, encoder.encode(`baldssl: ${e.message}\n`));
      exitCode = TRAP_EXIT_CODE;
    } else {
      throw e;
    }
  }
  const files = new Map<string, Uint8Array<ArrayBuffer>>();
  for (const [path, bytes] of host.files) {
    files.set(path, bytes.bytes());
  }
  return {
    exitCode,
    stdout: host.stdout.bytes(),
    stderr: host.stderr.bytes(),
    files,
  };
}

/** A standard stream. */
interface StdioEntry {
  kind: 'stdio';
}
/** A directory: the preopen, or one opened under it. */
interface DirEntry {
  kind: 'dir';
  path: string;
  preopen: boolean;
}
/** An open file, with what its rights allow. */
interface FileEntry {
  kind: 'file';
  path: string;
  pos: number;
  read: boolean;
  write: boolean;
  append: boolean;
}
type Entry = StdioEntry | DirEntry | FileEntry;

/** The file type of a descriptor. */
const filetype = (entry: Entry): Filetype => {
  switch (entry.kind) {
    case 'stdio':
      return Filetype.CHARACTER_DEVICE;
    case 'dir':
      return Filetype.DIRECTORY;
    case 'file':
      return Filetype.REGULAR_FILE;
  }
};

/**
 * Writes a `filestat` of a file of `type` and `size` bytes into `bytes`, its
 * `Filestat.SIZE` bytes: one link, and the fields this host does not keep
 * (device, inode, times) at zero.
 */
const writeFilestat = (
  bytes: Uint8Array<ArrayBuffer>,
  type: Filetype,
  size: number,
): void => {
  bytes.fill(UNSET);
  const view = new DataView(bytes.buffer, bytes.byteOffset, Filestat.SIZE);
  view.setUint8(Filestat.FILETYPE, type);
  view.setBigUint64(Filestat.NLINK, LINKS, true);
  view.setBigUint64(Filestat.FILE_SIZE, BigInt(size), true);
};

/**
 * The state of one run: the file system, the descriptors and the memory.
 * Exported for the tests, which call the imports on a memory of their own.
 */
export class Host {
  readonly args: Uint8Array[];
  readonly files: Map<string, Bytes>;
  readonly dirs: Set<string>;
  readonly fds: Map<number, Entry>;
  readonly stdout = new Bytes();
  readonly stderr = new Bytes();
  memory: WebAssembly.Memory | null = null;
  private readonly stdinBytes: Uint8Array;
  private readonly readStdin: ((max: number) => Uint8Array) | null;
  private stdinPos = 0;
  private readonly getRandomValues:
    ((view: Uint8Array<ArrayBuffer>) => void) | null;
  private readonly realtime: () => bigint;
  private readonly monotonic: () => bigint;

  constructor({
    args,
    files = new Map(),
    dirs = [],
    stdin = new Uint8Array(0),
    getRandomValues = typeof globalThis.crypto?.getRandomValues === 'function'
      ? view => {
          globalThis.crypto.getRandomValues(view);
        }
      : null,
    realtime = () => BigInt(Date.now()) * BigInt(NANOS_PER_MILLI),
    monotonic = () =>
      BigInt(Math.round(globalThis.performance.now() * NANOS_PER_MILLI)),
  }: RunOptions) {
    // Each argument reaches the module as a NUL-terminated string, which it
    // reads up to its first NUL: one inside would cut it short, silently.
    const cut = args.find(a => a.includes(NUL));
    if (cut !== undefined) {
      throw new TypeError(
        `an argument cannot contain a NUL character: ${JSON.stringify(cut)}`,
      );
    }
    this.args = [PROGRAM, ...args].map(a => encoder.encode(`${a}${NUL}`));
    this.files = new Map(
      [...files].map(([path, bytes]) => [path, new Bytes(bytes)]),
    );
    this.dirs = new Set(['', ...dirs]);
    this.stdinBytes = typeof stdin === 'function' ? new Uint8Array(0) : stdin;
    this.readStdin = typeof stdin === 'function' ? stdin : null;
    this.getRandomValues = getRandomValues;
    this.realtime = realtime;
    this.monotonic = monotonic;
    this.fds = new Map<number, Entry>([
      [Fd.STDIN, { kind: 'stdio' }],
      [Fd.STDOUT, { kind: 'stdio' }],
      [Fd.STDERR, { kind: 'stdio' }],
      [Fd.PREOPEN, { kind: 'dir', path: '', preopen: true }],
    ]);
  }

  /** The bytes [ptr, ptr + len) of the memory, or null if out of range. */
  range(ptr: Ptr, len: Ptr): Uint8Array<ArrayBuffer> | null {
    if (!this.memory) {
      return null;
    }
    const buffer = this.memory.buffer;
    const start = toU32(ptr);
    const length = toU32(len);
    if (start + length > buffer.byteLength) {
      return null;
    }
    return new Uint8Array(buffer, start, length);
  }

  /** A DataView of [ptr, ptr + len), or null if out of range. */
  view(ptr: Ptr, len: Ptr): DataView | null {
    const bytes = this.range(ptr, len);
    return bytes && new DataView(bytes.buffer, bytes.byteOffset, len);
  }

  /** The `len` iovecs at `iovs`, or null if one is out of range. */
  iovecs(iovs: Ptr, len: Ptr): Uint8Array[] | null {
    const count = toU32(len);
    const table = this.view(iovs, count * Iovec.SIZE);
    if (!table) {
      return null;
    }
    const out: Uint8Array[] = [];
    for (let i = 0; i < count; i++) {
      const at = i * Iovec.SIZE;
      const chunk = this.range(
        table.getUint32(at + Iovec.BUF, true),
        table.getUint32(at + Iovec.LEN, true),
      );
      if (!chunk) {
        return null;
      }
      out.push(chunk);
    }
    return out;
  }

  /** Appends to standard output or error, under their shared cap. */
  appendOutput(fd: number, chunk: Uint8Array): boolean {
    if (
      this.stdout.length + this.stderr.length + chunk.length >
      MAX_FILE_BYTES
    ) {
      return false;
    }
    const out = fd === Fd.STDOUT ? this.stdout : this.stderr;
    return out.writeAt(out.length, chunk);
  }

  /** Writes `values` as an array of pointers into their bytes at `buf`. */
  private writeList(values: Uint8Array[], ptrs: Ptr, buf: Ptr): Errno {
    const total = values.reduce((n, v) => n + v.length, 0);
    const table = this.view(ptrs, values.length * U32_BYTES);
    const bytes = this.range(buf, total);
    if (!table || !bytes) {
      return Errno.FAULT;
    }
    let offset = 0;
    values.forEach((v, i) => {
      table.setUint32(i * U32_BYTES, toU32(buf) + offset, true);
      bytes.set(v, offset);
      offset += v.length;
    });
    return Errno.SUCCESS;
  }

  /** Writes the two sizes of a list: its count and its bytes. */
  private writeSizes(values: Uint8Array[], countPtr: Ptr, sizePtr: Ptr): Errno {
    const count = this.view(countPtr, U32_BYTES);
    const size = this.view(sizePtr, U32_BYTES);
    if (!count || !size) {
      return Errno.FAULT;
    }
    count.setUint32(RESULT, values.length, true);
    size.setUint32(
      RESULT,
      values.reduce((n, v) => n + v.length, 0),
      true,
    );
    return Errno.SUCCESS;
  }

  /** The imports of the module. */
  imports(): Wasi {
    return {
      args_sizes_get: (argc, size) => this.writeSizes(this.args, argc, size),
      args_get: (argv, buf) => this.writeList(this.args, argv, buf),
      environ_sizes_get: (count, size) => this.writeSizes([], count, size),
      environ_get: (ptrs, buf) => this.writeList([], ptrs, buf),
      clock_time_get: (id, _precision, out) => this.clock(id, out),
      random_get: (ptr, len) => this.random(ptr, len),
      fd_write: (fd, iovs, iovsLen, nwritten) =>
        this.write(fd, iovs, iovsLen, nwritten),
      fd_read: (fd, iovs, iovsLen, nread) =>
        this.read(fd, iovs, iovsLen, nread),
      fd_close: fd => this.close(fd),
      fd_fdstat_get: (fd, out) => this.fdstat(fd, out),
      fd_filestat_get: (fd, out) => this.filestat(fd, out),
      fd_prestat_get: (fd, out) => this.prestat(fd, out),
      fd_prestat_dir_name: (fd, ptr, len) => this.prestatName(fd, ptr, len),
      path_open: (
        dirfd,
        _dirflags,
        path,
        pathLen,
        oflags,
        rightsBase,
        _rightsInheriting,
        fdflags,
        out,
      ) => this.open(dirfd, path, pathLen, oflags, rightsBase, fdflags, out),
      // No symbolic link is held, so following them or not is the same.
      path_filestat_get: (dirfd, _flags, path, pathLen, out) =>
        this.pathFilestat(dirfd, path, pathLen, out),
      proc_exit: code => {
        throw new Exit(code);
      },
    };
  }

  private clock(id: number, out: Ptr): Errno {
    const view = this.view(out, U64_BYTES);
    if (!view) {
      return Errno.FAULT;
    }
    let now: bigint;
    switch (id) {
      case Clock.REALTIME:
        now = this.realtime();
        break;
      case Clock.MONOTONIC:
        now = this.monotonic();
        break;
      default:
        // The process and thread CPU-time clocks: not provided.
        return Errno.INVAL;
    }
    view.setBigUint64(RESULT, now, true);
    return Errno.SUCCESS;
  }

  private random(ptr: Ptr, len: Ptr): Errno {
    const buf = this.range(ptr, len);
    if (!buf) {
      return Errno.FAULT;
    }
    if (!this.getRandomValues) {
      return Errno.NOSYS;
    }
    for (let i = 0; i < buf.length; i += RANDOM_CHUNK) {
      this.getRandomValues(buf.subarray(i, i + RANDOM_CHUNK));
    }
    return Errno.SUCCESS;
  }

  private write(fd: number, iovs: Ptr, iovsLen: Ptr, nwritten: Ptr): Errno {
    const entry = this.fds.get(fd);
    const out = this.view(nwritten, U32_BYTES);
    const chunks = this.iovecs(iovs, iovsLen);
    if (!out || !chunks) {
      return Errno.FAULT;
    }
    let written = 0;
    if (entry?.kind === 'stdio' && fd !== Fd.STDIN) {
      for (const chunk of chunks) {
        if (!this.appendOutput(fd, chunk)) {
          return Errno.FBIG;
        }
        written += chunk.length;
      }
    } else if (entry?.kind === 'file' && entry.write) {
      const file = this.files.get(entry.path);
      if (!file) {
        return Errno.BADF;
      }
      for (const chunk of chunks) {
        const at = entry.append ? file.length : entry.pos;
        if (!file.writeAt(at, chunk)) {
          return Errno.FBIG;
        }
        entry.pos = at + chunk.length;
        written += chunk.length;
      }
    } else {
      return Errno.BADF;
    }
    out.setUint32(RESULT, written, true);
    return Errno.SUCCESS;
  }

  private read(fd: number, iovs: Ptr, iovsLen: Ptr, nread: Ptr): Errno {
    const entry = this.fds.get(fd);
    const out = this.view(nread, U32_BYTES);
    const chunks = this.iovecs(iovs, iovsLen);
    if (!out || !chunks) {
      return Errno.FAULT;
    }
    if (entry?.kind === 'dir') {
      return Errno.ISDIR;
    }
    let read = 0;
    if (entry?.kind === 'stdio' && fd === Fd.STDIN && this.readStdin) {
      for (const chunk of chunks) {
        const piece = this.readStdin(chunk.length).subarray(0, chunk.length);
        chunk.set(piece);
        read += piece.length;
        if (piece.length < chunk.length) {
          break;
        }
      }
    } else if (
      (entry?.kind === 'stdio' && fd === Fd.STDIN) ||
      (entry?.kind === 'file' && entry.read)
    ) {
      const source =
        entry.kind === 'file'
          ? (this.files.get(entry.path)?.bytes() ?? new Uint8Array(0))
          : this.stdinBytes;
      let pos = entry.kind === 'file' ? entry.pos : this.stdinPos;
      for (const chunk of chunks) {
        const piece = source.subarray(pos, pos + chunk.length);
        chunk.set(piece);
        pos += piece.length;
        read += piece.length;
        if (piece.length < chunk.length) {
          break;
        }
      }
      if (entry.kind === 'file') {
        entry.pos = pos;
      } else {
        this.stdinPos = pos;
      }
    } else {
      return Errno.BADF;
    }
    out.setUint32(RESULT, read, true);
    return Errno.SUCCESS;
  }

  private close(fd: number): Errno {
    const entry = this.fds.get(fd);
    if (!entry || (entry.kind === 'dir' && entry.preopen)) {
      return Errno.BADF;
    }
    this.fds.delete(fd);
    return Errno.SUCCESS;
  }

  private fdstat(fd: number, out: Ptr): Errno {
    const entry = this.fds.get(fd);
    const view = this.view(out, Fdstat.SIZE);
    if (!view) {
      return Errno.FAULT;
    }
    if (!entry) {
      return Errno.BADF;
    }
    const append = entry.kind === 'file' && entry.append;
    view.setUint8(Fdstat.FILETYPE, filetype(entry));
    view.setUint16(Fdstat.FLAGS, append ? FDFLAGS_APPEND : NO_FDFLAGS, true);
    view.setBigUint64(Fdstat.RIGHTS_BASE, ALL_RIGHTS, true);
    view.setBigUint64(Fdstat.RIGHTS_INHERITING, ALL_RIGHTS, true);
    return Errno.SUCCESS;
  }

  private filestat(fd: number, out: Ptr): Errno {
    const entry = this.fds.get(fd);
    const bytes = this.range(out, Filestat.SIZE);
    if (!bytes) {
      return Errno.FAULT;
    }
    if (!entry) {
      return Errno.BADF;
    }
    const size =
      entry.kind === 'file' ? (this.files.get(entry.path)?.length ?? 0) : 0;
    writeFilestat(bytes, filetype(entry), size);
    return Errno.SUCCESS;
  }

  /** The `filestat` of the file or directory `path` names from `dirfd`. */
  private pathFilestat(
    dirfd: number,
    pathPtr: Ptr,
    pathLen: Ptr,
    out: Ptr,
  ): Errno {
    const bytes = this.range(out, Filestat.SIZE);
    if (!bytes) {
      return Errno.FAULT;
    }
    const path = this.target(dirfd, pathPtr, pathLen);
    if (typeof path === 'number') {
      return path;
    }
    if (this.dirs.has(path)) {
      writeFilestat(bytes, Filetype.DIRECTORY, 0);
      return Errno.SUCCESS;
    }
    const file = this.files.get(path);
    if (!file) {
      return Errno.NOENT;
    }
    writeFilestat(bytes, Filetype.REGULAR_FILE, file.length);
    return Errno.SUCCESS;
  }

  /**
   * The path `pathPtr` names from the directory `dirfd`, resolved, or the
   * error: EFAULT out of memory, EBADF or ENOTDIR for `dirfd`, EILSEQ for a
   * name that is not UTF-8, EINVAL for a NUL, and resolve's errors.
   */
  private target(dirfd: number, pathPtr: Ptr, pathLen: Ptr): string | Errno {
    const base = this.fds.get(dirfd);
    const name = this.range(pathPtr, pathLen);
    if (!name) {
      return Errno.FAULT;
    }
    if (base?.kind !== 'dir') {
      return base ? Errno.NOTDIR : Errno.BADF;
    }
    let relative: string;
    try {
      relative = decoder.decode(name);
    } catch {
      return Errno.ILSEQ;
    }
    if (relative.includes(NUL)) {
      return Errno.INVAL;
    }
    return resolve(base.path, relative);
  }

  private prestat(fd: number, out: Ptr): Errno {
    const view = this.view(out, Prestat.SIZE);
    if (!view) {
      return Errno.FAULT;
    }
    if (fd !== Fd.PREOPEN) {
      return Errno.BADF;
    }
    view.setUint8(Prestat.TAG, PREOPENTYPE_DIR);
    view.setUint32(Prestat.NAME_LEN, PREOPEN_NAME.length, true);
    return Errno.SUCCESS;
  }

  private prestatName(fd: number, ptr: Ptr, len: Ptr): Errno {
    const buf = this.range(ptr, len);
    if (!buf) {
      return Errno.FAULT;
    }
    if (fd !== Fd.PREOPEN) {
      return Errno.BADF;
    }
    if (buf.length < PREOPEN_NAME.length) {
      return Errno.INVAL;
    }
    buf.set(PREOPEN_NAME);
    return Errno.SUCCESS;
  }

  private open(
    dirfd: number,
    pathPtr: Ptr,
    pathLen: Ptr,
    oflags: number,
    rightsBase: bigint,
    fdflags: number,
    out: Ptr,
  ): Errno {
    const fdOut = this.view(out, U32_BYTES);
    if (!fdOut) {
      return Errno.FAULT;
    }
    const path = this.target(dirfd, pathPtr, pathLen);
    if (typeof path === 'number') {
      return path;
    }
    if (this.fds.size >= MAX_OPEN_FILES) {
      return Errno.MFILE;
    }
    let entry: Entry;
    if (this.dirs.has(path)) {
      if (oflags & (Oflags.CREAT | Oflags.TRUNC)) {
        return Errno.ISDIR;
      }
      entry = { kind: 'dir', path, preopen: false };
    } else if (oflags & Oflags.DIRECTORY) {
      return this.files.has(path) ? Errno.NOTDIR : Errno.NOENT;
    } else {
      if (this.files.has(path)) {
        if (oflags & Oflags.CREAT && oflags & Oflags.EXCL) {
          return Errno.EXIST;
        }
        if (oflags & Oflags.TRUNC) {
          this.files.set(path, new Bytes());
        }
      } else if (oflags & Oflags.CREAT && this.dirs.has(parentOf(path))) {
        this.files.set(path, new Bytes());
      } else {
        return Errno.NOENT;
      }
      const rights = BigInt.asUintN(RIGHTS_BITS, rightsBase);
      entry = {
        kind: 'file',
        path,
        pos: 0,
        read: (rights & RIGHT_FD_READ) !== 0n,
        write: (rights & RIGHT_FD_WRITE) !== 0n,
        append: (fdflags & FDFLAGS_APPEND) !== 0,
      };
    }
    let fd: number = Fd.PREOPEN + 1;
    while (this.fds.has(fd)) {
      fd++;
    }
    this.fds.set(fd, entry);
    fdOut.setUint32(RESULT, fd, true);
    return Errno.SUCCESS;
  }
}
