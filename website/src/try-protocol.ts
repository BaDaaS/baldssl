// The messages between the page (src/try.ts) and the Worker that runs one
// command (src/try-worker.ts).

import type { Outcome } from './wasi.ts';

/**
 * One command: the module, compiled and checked by the page, the
 * arguments, and the files, copied (the page keeps its own until the
 * outcome arrives, so a command that is stopped loses nothing).
 */
export interface RunRequest {
  module: WebAssembly.Module;
  args: string[];
  files: Map<string, Uint8Array>;
}

/** What the command gave, or why the Worker could not run it. */
export type RunResponse =
  { ok: true; outcome: Outcome } | { ok: false; error: string };
