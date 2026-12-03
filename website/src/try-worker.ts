// The Worker that runs one command for the page (src/try.ts), off the main
// thread, through the in-memory WASI host (src/wasi.ts). The page starts a
// new Worker for every command and terminates it after the outcome, or
// when the command runs too long, so no key outlives its command in this
// Worker's memory.
//
// It fetches nothing: the page sends the module, already compiled and
// checked against its SHA-256, and the only imports the module has are the
// host's, which reach no network and no real file system.

import type { RunRequest, RunResponse } from './try-protocol.ts';
import { run } from './wasi.ts';

/**
 * What this script uses of its global scope, a DedicatedWorkerGlobalScope
 * (the HTML standard, "Dedicated workers",
 * https://html.spec.whatwg.org/multipage/workers.html#dedicated-workers-and-the-dedicatedworkerglobalscope-interface).
 * Declared here rather than through the WebWorker library, which cannot be
 * combined with the DOM library the page is checked with.
 */
interface WorkerScope {
  addEventListener(
    type: 'message',
    listener: (event: MessageEvent<RunRequest>) => void,
  ): void;
  postMessage(message: RunResponse, transfer: Transferable[]): void;
}

const scope = globalThis as unknown as WorkerScope;

const handle = async ({ module, args, files }: RunRequest): Promise<void> => {
  try {
    const outcome = await run(module, { args, files });
    // The buffers move to the page rather than being copied.
    const transfer = [
      outcome.stdout.buffer,
      outcome.stderr.buffer,
      ...[...outcome.files.values()].map(bytes => bytes.buffer),
    ];
    scope.postMessage({ ok: true, outcome }, transfer);
  } catch (e) {
    scope.postMessage({ ok: false, error: String(e) }, []);
  }
};

scope.addEventListener('message', event => {
  void handle(event.data);
});
