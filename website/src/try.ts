// The page that runs baldssl in the browser (try.html).
//
// A task (src/try-forms.ts) is a form whose typed fields write the command
// line; the command can also be edited by hand, and is what runs. Each
// release line is its own build of the module, fetched once, checked
// against the SHA-256 fixed when the site was built, and compiled here;
// each command then runs in a new Worker (src/try-worker.ts), terminated
// after it, or after RUN_TIMEOUT_MS. The files live in this page's memory
// only, and are gone when it is closed. Each run is numbered, and the page
// says which files it created and which it replaced.
//
// Everything a command prints, every file's contents and every file name is
// shown as text (textContent and element construction), never parsed as
// HTML: a certificate's fields are chosen by whoever made it. The policy of
// the page (vite.config.js, contentSecurityPolicy) forbids requests to any
// other origin, inline scripts and HTML strings in script sinks (Trusted
// Types), so a mistake here could not load or run anything else.

import workerUrl from './try-worker.ts?worker&url';
import { lines } from 'virtual:baldssl-wasm';

import { ArgvError, split } from './argv.ts';
import {
  TASKS,
  choicesFor,
  display,
  freeName,
  initialValues,
  kindOf,
  outputsOf,
  problems,
  type Catalog,
  type Field,
  type FileField,
  type FileKind,
  type Task,
} from './try-forms.ts';
import type { RunRequest, RunResponse } from './try-protocol.ts';
import { view } from './try-view.ts';
import { MAX_FILE_BYTES, resolve, type Outcome } from './wasi.ts';

/** How long a command may run before its Worker is terminated. */
const RUN_TIMEOUT_MS = 60_000;
const MS_PER_S = 1000;
/** The most bytes the page holds in files, all together. */
const MAX_TOTAL_BYTES = 4 * MAX_FILE_BYTES;
/** Bytes per kibibyte and per mebibyte, for showing sizes. */
const KIB = 1024;
const MIB = KIB * KIB;
/** Decimals of a size in KiB or MiB. */
const SIZE_DECIMALS = 1;
/** The Trusted Types policy that alone may name the Worker's script. */
const POLICY_NAME = 'baldssl-worker';
/** Hexadecimal digits per byte. */
const HEX_DIGITS = 2;
const HEX = 16;
/** How long the copy button says it copied, before it reads Copy again. */
const COPIED_MS = 1500;
/** The exit code of a command that succeeded. */
const EXIT_SUCCESS = 0;
/** The fewest rows of the command box; it grows to fit the command. */
const MIN_COMMAND_ROWS = 4;
/** The run number of a file the user added. */
const UPLOADED = 0;
/** The UTF-8 decoder for output: invalid bytes mean binary output. */
const utf8 = new TextDecoder('utf-8', { fatal: true });

function fail(message: string): never {
  throw new Error(message);
}

/** The page's elements, by id, of the type each must be. */
const element = <T extends HTMLElement>(id: string, type: new () => T): T => {
  const found = document.getElementById(id);
  if (!(found instanceof type)) {
    throw new TypeError(`#${id} is missing or not a ${type.name}`);
  }
  return found;
};

const form = element('try-form', HTMLFormElement);
const taskSelect = element('try-task', HTMLSelectElement);
const lineSelect = element('try-line', HTMLSelectElement);
const taskDescription = element('try-task-description', HTMLParagraphElement);
const fieldset = element('try-fields', HTMLFieldSetElement);
const command = element('try-command', HTMLTextAreaElement);
const edited = element('try-edited', HTMLParagraphElement);
const copyButton = element('try-copy', HTMLButtonElement);
const runButton = element('try-run', HTMLButtonElement);
const status = element('try-status', HTMLParagraphElement);
const noRun = element('try-no-run', HTMLParagraphElement);
const summary = element('try-summary', HTMLUListElement);
const stdout = element('try-stdout', HTMLPreElement);
const stderr = element('try-stderr', HTMLPreElement);
const fileList = element('try-files', HTMLUListElement);
const noFiles = element('try-no-files', HTMLParagraphElement);
const upload = element('try-upload', HTMLInputElement);
const clear = element('try-clear', HTMLButtonElement);
const viewer = element('try-viewer', HTMLElement);
const viewerName = element('try-viewer-name', HTMLHeadingElement);
const viewerMeta = element('try-viewer-meta', HTMLParagraphElement);
const viewerContent = element('try-viewer-content', HTMLPreElement);
const viewerClose = element('try-viewer-close', HTMLButtonElement);
const confirmBox = element('try-confirm', HTMLDivElement);
const confirmText = element('try-confirm-text', HTMLParagraphElement);
const confirmReplace = element('try-confirm-replace', HTMLButtonElement);
const confirmRename = element('try-confirm-rename', HTMLButtonElement);
const confirmCancel = element('try-confirm-cancel', HTMLButtonElement);

/** How a file came to be what it is. */
type Change = 'created' | 'replaced' | 'uploaded';

/** A file of the page: its bytes, and the run that last wrote it. */
interface PageFile {
  bytes: Uint8Array;
  kind: FileKind;
  change: Change;
  /** The run that created or replaced it; UPLOADED for an upload. */
  run: number;
}

/** The files of the page, by name. */
let files = new Map<string, PageFile>();
/** The runs so far. */
let runs = 0;
/** The task shown, and the values of its fields. */
let task: Task = TASKS[0] ?? fail('no tasks');
let values: Record<string, string> = {};
/** The command waiting for the user to say whether to replace files. */
let pending: string[] | null = null;
/** Each release line's module, once fetched, checked and compiled. */
const compiled = new Map<string, Promise<WebAssembly.Module>>();

const catalog = (): Catalog =>
  new Map([...files].map(([name, f]) => [name, f.kind]));

/** The URL of the Worker's script, through Trusted Types where enforced. */
const workerScriptUrl = (): string | TrustedScriptURL => {
  const href = new URL(workerUrl, import.meta.url).href;
  const factory = globalThis.trustedTypes;
  if (!factory) {
    return href;
  }
  const policy = factory.createPolicy(POLICY_NAME, {
    createScriptURL: (input: string): string => {
      if (input !== href) {
        throw new TypeError(`refusing a Worker script other than ${href}`);
      }
      return input;
    },
  });
  return policy.createScriptURL(href);
};
const scriptUrl = workerScriptUrl();

const hex = (bytes: ArrayBuffer): string =>
  [...new Uint8Array(bytes)]
    .map(b => b.toString(HEX).padStart(HEX_DIGITS, '0'))
    .join('');

/** The release line picked. */
const currentLine = () =>
  lines.find(l => l.feature === lineSelect.value) ?? fail('no release line');

/** Fetches a line's module, checks its SHA-256, and compiles it. */
const loadModule = async (
  url: string,
  sha256: string,
): Promise<WebAssembly.Module> => {
  if (!globalThis.crypto?.subtle) {
    throw new Error(
      'this browser has no Web Crypto (crypto.subtle), which the page ' +
        'needs to check the module and to make keys',
    );
  }
  const response = await fetch(new URL(url, document.baseURI));
  if (!response.ok) {
    throw new Error(`fetching the module: HTTP ${response.status}`);
  }
  const bytes = await response.arrayBuffer();
  const digest = hex(await crypto.subtle.digest('SHA-256', bytes));
  if (digest !== sha256) {
    throw new Error(
      `the module's SHA-256 is ${digest}, not ${sha256}: refusing to run it`,
    );
  }
  return WebAssembly.compile(bytes);
};

/** Runs `args` in a new Worker, which ends with the command. */
const runInWorker = (
  module: WebAssembly.Module,
  args: string[],
  input: Map<string, Uint8Array>,
): Promise<Outcome> =>
  new Promise((done, failed) => {
    // The DOM types take a string or a URL; a browser enforcing Trusted
    // Types takes, and here requires, the TrustedScriptURL.
    const worker = new Worker(scriptUrl as string, { type: 'module' });
    const stop = (): void => {
      clearTimeout(timer);
      worker.terminate();
    };
    const timer = setTimeout(() => {
      stop();
      failed(
        new Error(`the command ran longer than ${RUN_TIMEOUT_MS / MS_PER_S} s`),
      );
    }, RUN_TIMEOUT_MS);
    worker.addEventListener('message', (event: MessageEvent<RunResponse>) => {
      stop();
      if (event.data.ok) {
        done(event.data.outcome);
      } else {
        failed(new Error(event.data.error));
      }
    });
    worker.addEventListener('error', event => {
      stop();
      failed(new Error(event.message || 'the Worker failed'));
    });
    const request: RunRequest = { module, args, files: input };
    worker.postMessage(request);
  });

const size = (n: number): string =>
  n < KIB
    ? `${n} bytes`
    : n < MIB
      ? `${(n / KIB).toFixed(SIZE_DECIMALS)} KiB`
      : `${(n / MIB).toFixed(SIZE_DECIMALS)} MiB`;

/** Output as text, or a line saying it is binary. */
const asText = (bytes: Uint8Array): string => {
  try {
    return utf8.decode(bytes);
  } catch {
    return `(${size(bytes.length)} of binary output: write it to a file with -out)`;
  }
};

/** Offers `bytes` as a download named `name`. */
const download = (name: string, bytes: Uint8Array): void => {
  const blob = new Blob([bytes.slice()], { type: 'application/octet-stream' });
  const href = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = href;
  link.download = name;
  link.click();
  // After the click has started the download.
  setTimeout(() => URL.revokeObjectURL(href));
};

/** Overwrites a file's bytes (as far as JavaScript can). */
const wipe = (f: PageFile): void => {
  f.bytes.fill(0);
};

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i]);

const SMALL_BUTTON =
  'rounded-md px-2 py-0.5 text-xs font-medium text-muted transition-colors duration-200 hover:text-foreground focus-visible:ring-2 focus-visible:ring-focus focus-visible:outline-none';
const BADGE = 'rounded-md px-2 py-0.5 font-medium';
const INPUT_CLASS =
  'mt-1 block w-full rounded-lg border border-border bg-background px-3 py-2 text-sm text-foreground focus-visible:ring-2 focus-visible:ring-focus focus-visible:outline-none aria-invalid:border-warning';

const button = (
  label: string,
  name: string,
  onClick: () => void,
): HTMLButtonElement => {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = label;
  b.className = SMALL_BUTTON;
  b.setAttribute('aria-label', `${label} ${name}`);
  b.addEventListener('click', onClick);
  return b;
};

const badge = (text: string, colors: string): HTMLSpanElement => {
  const span = document.createElement('span');
  span.className = `${BADGE} ${colors}`;
  span.textContent = text;
  return span;
};

const say = (text: string): void => {
  status.textContent = text;
};

/** How and when a file was last written. */
const changeText = (f: PageFile): string =>
  f.change === 'uploaded' ? 'added by you' : `${f.change} by run ${f.run}`;

// The viewer.

/** Shows a file in the viewer. */
const showFile = (name: string): void => {
  const f = files.get(name);
  if (!f) {
    viewer.hidden = true;
    return;
  }
  const shown = view(f.bytes);
  viewerName.textContent = name;
  viewerMeta.textContent =
    `${f.kind === 'other' ? 'file' : f.kind}, ${size(f.bytes.length)}, ` +
    `${changeText(f)}; ` +
    (shown.form === 'text' ? 'text' : 'binary, shown in hexadecimal') +
    (shown.truncated ? '; only the beginning is shown' : '');
  viewerContent.textContent = shown.content;
  // Text wraps (a PEM line is long); a dump keeps its columns.
  viewerContent.classList.toggle('whitespace-pre-wrap', shown.form === 'text');
  viewerContent.classList.toggle('break-all', shown.form === 'text');
  viewerContent.classList.toggle('whitespace-pre', shown.form === 'hex');
  viewer.hidden = false;
  viewer.dataset['file'] = name;
};

// The form.

const controlId = (field: Field): string => `try-field-${field.id}`;
const errorId = (field: Field): string => `try-field-${field.id}-error`;

/** The options of a file field: the page's files of its kinds. */
const fillFileOptions = (
  select: HTMLSelectElement,
  field: FileField,
  value: string,
): void => {
  const names = choicesFor(field, catalog());
  select.replaceChildren(
    ...(names.length === 0
      ? [new Option(`No ${field.accept.join(' or ')} yet`, '')]
      : names.map(n => new Option(n, n, false, n === value))),
  );
  select.disabled = names.length === 0;
};

/** The control of one field, as its type asks. */
const control = (field: Field): HTMLInputElement | HTMLSelectElement => {
  const value = values[field.id] ?? '';
  switch (field.type) {
    case 'choice': {
      const select = document.createElement('select');
      for (const o of field.options) {
        select.append(new Option(o.label, o.value, false, o.value === value));
      }
      return select;
    }
    case 'file': {
      const select = document.createElement('select');
      fillFileOptions(select, field, value);
      return select;
    }
    case 'number': {
      const input = document.createElement('input');
      input.type = 'number';
      input.min = String(field.min);
      input.max = String(field.max);
      input.step = '1';
      input.value = value;
      return input;
    }
    case 'text':
    case 'output': {
      const input = document.createElement('input');
      input.type = 'text';
      input.value = value;
      input.spellcheck = false;
      input.autocomplete = 'off';
      if (field.type === 'text') {
        input.maxLength = field.maxLength;
        input.required = field.required;
      } else {
        input.classList.add('font-mono');
      }
      return input;
    }
  }
};

/** Marks the fields with a problem; true when there is none. */
const showProblems = (): boolean => {
  const found = problems(task, values, catalog());
  for (const field of task.fields) {
    const message = found.get(field.id);
    document
      .getElementById(controlId(field))
      ?.setAttribute('aria-invalid', String(message !== undefined));
    const error = document.getElementById(errorId(field));
    if (error) {
      error.textContent = message ?? '';
    }
    if (message !== undefined && field.advanced) {
      error?.closest('details')?.setAttribute('open', '');
    }
  }
  return found.size === 0;
};

/** Writes the command the fields give, or nothing while one is invalid. */
const writeCommand = (): void => {
  edited.hidden = true;
  command.value = showProblems() ? display(task.build(values)) : '';
  fitCommand();
};

/**
 * Grows the command box to show the whole command, and offers to copy it
 * when there is one.
 */
const fitCommand = (): void => {
  command.rows = Math.max(MIN_COMMAND_ROWS, command.value.split('\n').length);
  copyButton.disabled = command.value.trim() === '';
};

/** The timer that sets the copy button back to Copy, while it says Copied. */
let copiedTimer: ReturnType<typeof setTimeout> | undefined;

/**
 * Puts the command, as the box shows it, on the clipboard: a command with
 * backslash continuations stays one shell command when pasted.
 */
const copyCommand = async (): Promise<void> => {
  try {
    await navigator.clipboard.writeText(command.value);
  } catch (e) {
    // The browser may refuse: no permission, or the page not focused.
    say(`Could not copy the command: ${String(e)}`);
    return;
  }
  copyButton.textContent = 'Copied';
  clearTimeout(copiedTimer);
  copiedTimer = setTimeout(() => {
    copyButton.textContent = 'Copy';
  }, COPIED_MS);
};

/** Draws the fields of the task. */
const showTask = (): void => {
  taskDescription.textContent = task.description;
  const legend = fieldset.querySelector('legend');
  fieldset.replaceChildren(...(legend ? [legend] : []));
  // The fields most people leave as they are, folded under "More options".
  const more = document.createElement('details');
  more.className = 'sm:col-span-2';
  const moreSummary = document.createElement('summary');
  moreSummary.className =
    'cursor-pointer rounded-md text-sm font-medium text-foreground focus-visible:ring-2 focus-visible:ring-focus focus-visible:outline-none';
  moreSummary.textContent = 'More options';
  const moreGrid = document.createElement('div');
  moreGrid.className = 'mt-4 grid gap-4 sm:grid-cols-2';
  more.append(moreSummary, moreGrid);
  for (const field of task.fields) {
    const wrapper = document.createElement('div');
    const label = document.createElement('label');
    label.className = 'text-sm font-medium';
    label.htmlFor = controlId(field);
    label.textContent = field.label;
    const input = control(field);
    input.id = controlId(field);
    input.className = `${INPUT_CLASS} ${input.className}`.trim();
    const error = document.createElement('p');
    error.id = errorId(field);
    error.className = 'mt-1 text-xs font-medium text-warning';
    error.setAttribute('aria-live', 'polite');
    input.setAttribute('aria-describedby', error.id);
    input.addEventListener('input', () => {
      values[field.id] = input.value;
      writeCommand();
    });
    wrapper.append(label, input);
    if (field.help) {
      const help = document.createElement('p');
      help.className = 'mt-1 text-xs text-muted';
      help.textContent = field.help;
      wrapper.append(help);
    }
    wrapper.append(error);
    (field.advanced ? moreGrid : fieldset).append(wrapper);
  }
  if (moreGrid.childElementCount > 0) {
    fieldset.append(more);
  }
  writeCommand();
};

/** Refreshes the file fields after the files changed. */
const refreshFileFields = (): void => {
  let changed = false;
  for (const field of task.fields) {
    const select = document.getElementById(controlId(field));
    if (field.type !== 'file' || !(select instanceof HTMLSelectElement)) {
      continue;
    }
    const names = choicesFor(field, catalog());
    const current = values[field.id] ?? '';
    // Keep the choice while it exists, and take the first file otherwise.
    const next = names.includes(current) ? current : (names[0] ?? '');
    changed ||= next !== current;
    values[field.id] = next;
    fillFileOptions(select, field, next);
  }
  // A command edited by hand stays as it is unless a file it used is gone.
  if (edited.hidden || changed) {
    writeCommand();
  } else {
    showProblems();
  }
};

const selectTask = (id: string): void => {
  task = TASKS.find(t => t.id === id) ?? fail(`no task ${id}`);
  values = initialValues(task, catalog());
  showTask();
};

// The files.

/** Draws the file list, and the file fields that offer the files. */
const showFiles = (): void => {
  const items = [...files].sort(([a], [b]) => a.localeCompare(b));
  fileList.replaceChildren(
    ...items.map(([name, f]) => {
      const item = document.createElement('li');
      item.className = 'border-t border-border py-2 first:border-t-0';
      item.dataset['file'] = name;
      const top = document.createElement('div');
      top.className = 'flex flex-wrap items-center justify-between gap-2';
      const label = document.createElement('span');
      label.className = 'min-w-0 font-mono text-sm break-all text-foreground';
      label.textContent = name;
      const actions = document.createElement('span');
      actions.className = 'flex items-center';
      actions.append(
        button('View', name, () => showFile(name)),
        button('Download', name, () => download(name, f.bytes)),
        button('Remove', name, () => {
          wipe(f);
          files.delete(name);
          if (viewer.dataset['file'] === name) {
            viewer.hidden = true;
          }
          showFiles();
        }),
      );
      top.append(label, actions);
      const details = document.createElement('div');
      details.className =
        'mt-1 flex flex-wrap items-center gap-2 text-xs text-muted';
      details.append(size(f.bytes.length));
      if (f.kind === 'private key') {
        details.append(badge('private key', 'bg-warning-subtle text-warning'));
      } else if (f.kind !== 'other') {
        details.append(badge(f.kind, 'bg-muted-subtle text-muted'));
      }
      const latest = f.run === runs && f.run !== UPLOADED;
      details.append(
        badge(
          changeText(f),
          latest ? 'bg-info-subtle text-info' : 'bg-muted-subtle text-muted',
        ),
      );
      item.append(top, details);
      return item;
    }),
  );
  noFiles.hidden = files.size > 0;
  clear.disabled = files.size === 0;
  refreshFileFields();
};

// Running.

/** Lists what a run did: the line, the exit code, the files. */
const showOutcome = (
  outcome: Outcome,
  created: readonly string[],
  replaced: readonly string[],
): void => {
  noRun.hidden = true;
  const ok = outcome.exitCode === EXIT_SUCCESS;
  const items: [string, string][] = [
    [
      `Run ${runs}, as ${currentLine().label}: exit code ${outcome.exitCode} (${ok ? 'success' : 'failed'})`,
      ok ? 'text-success' : 'text-warning',
    ],
    ...created.map((n): [string, string] => [
      `Created ${n}`,
      'text-foreground',
    ]),
    ...replaced.map((n): [string, string] => [
      `Replaced ${n}: the previous one is gone`,
      'text-foreground',
    ]),
  ];
  if (outcome.stdout.length === 0) {
    items.push([
      created.length + replaced.length > 0
        ? 'It printed nothing: what it made is in the files (View shows them).'
        : 'It printed nothing.',
      'text-muted',
    ]);
  }
  summary.replaceChildren(
    ...items.map(([text, color]) => {
      const li = document.createElement('li');
      li.className = color;
      li.textContent = text;
      return li;
    }),
  );
  stdout.textContent = asText(outcome.stdout);
  stderr.textContent = asText(outcome.stderr);
};

/** The module of the line picked, fetched and checked once. */
const moduleFor = (feature: string, url: string, sha256: string) => {
  let module = compiled.get(feature);
  if (!module) {
    module = loadModule(url, sha256);
    compiled.set(feature, module);
    // A module that failed to load is fetched again on the next run.
    module.catch(() => compiled.delete(feature));
  }
  return module;
};

const run = async (): Promise<void> => {
  let args: string[];
  try {
    args = split(command.value);
  } catch (e) {
    if (e instanceof ArgvError) {
      say(e.message);
      return;
    }
    throw e;
  }
  if (args.length === 0) {
    say(
      showProblems()
        ? 'Type a command, or pick a task above.'
        : 'Fix the options marked above.',
    );
    return;
  }
  const existing = outputsOf(args).filter(name => files.has(name));
  if (existing.length > 0) {
    askToReplace(args, existing);
    return;
  }
  await execute(args);
};

/** The output fields of the task that name one of `names`. */
const outputFieldsNaming = (names: readonly string[]) =>
  task.fields.filter(
    f => f.type === 'output' && names.includes(values[f.id] ?? ''),
  );

/**
 * Stops before a command that would replace files: says which, and waits
 * for the user to replace them, write to new names, or cancel.
 */
const askToReplace = (args: string[], existing: readonly string[]): void => {
  pending = args;
  const list = existing.join(' and ');
  confirmText.textContent =
    existing.length === 1
      ? `${list} already exists.`
      : `${list} already exist.`;
  // New names need the command to come from the form, whose output fields
  // name every file it would replace.
  confirmRename.hidden =
    !edited.hidden || outputFieldsNaming(existing).length !== existing.length;
  confirmBox.hidden = false;
  runButton.disabled = true;
  say('Waiting: the command would replace files.');
  confirmReplace.focus();
};

const closeConfirm = (): void => {
  pending = null;
  confirmBox.hidden = true;
  runButton.disabled = false;
};

/** Runs `args` and shows what it did. */
const execute = async (args: string[]): Promise<void> => {
  runButton.disabled = true;
  say('Running...');
  try {
    const line = currentLine();
    const module = await moduleFor(line.feature, line.url, line.sha256);
    const input = new Map([...files].map(([n, f]) => [n, f.bytes]));
    const outcome = await runInWorker(module, args, input);
    runs += 1;
    const created: string[] = [];
    const replaced: string[] = [];
    const next = new Map<string, PageFile>();
    for (const [name, bytes] of outcome.files) {
      const before = files.get(name);
      if (before && sameBytes(before.bytes, bytes)) {
        next.set(name, { ...before, bytes });
        continue;
      }
      (before ? replaced : created).push(name);
      next.set(name, {
        bytes,
        kind: kindOf(bytes),
        change: before ? 'replaced' : 'created',
        run: runs,
      });
    }
    // The Worker had copies; its outcome replaces every file.
    files.forEach(wipe);
    files = next;
    showOutcome(outcome, created.sort(), replaced.sort());
    showFiles();
    const open = viewer.dataset['file'];
    if (open !== undefined && !viewer.hidden) {
      showFile(open);
    }
    say(
      outcome.exitCode === EXIT_SUCCESS
        ? `Done (run ${runs}).`
        : `The command failed (run ${runs}): see the messages below.`,
    );
  } catch (e) {
    say(String(e instanceof Error ? e.message : e));
  } finally {
    runButton.disabled = false;
  }
};

/** Adds the uploaded files, refusing names and sizes the page cannot hold. */
const add = async (list: FileList): Promise<void> => {
  const refused: string[] = [];
  for (const file of list) {
    const total = [...files.values()].reduce((n, f) => n + f.bytes.length, 0);
    if (resolve('', file.name) !== file.name || file.name.startsWith('-')) {
      refused.push(`${file.name}: not a plain file name`);
    } else if (file.size > MAX_FILE_BYTES) {
      refused.push(`${file.name}: larger than ${size(MAX_FILE_BYTES)}`);
    } else if (total + file.size > MAX_TOTAL_BYTES) {
      refused.push(
        `${file.name}: the page holds ${size(MAX_TOTAL_BYTES)} at most`,
      );
    } else {
      const old = files.get(file.name);
      if (old) {
        wipe(old);
      }
      const bytes = new Uint8Array(await file.arrayBuffer());
      files.set(file.name, {
        bytes,
        kind: kindOf(bytes),
        change: 'uploaded',
        run: UPLOADED,
      });
    }
  }
  upload.value = '';
  showFiles();
  say(refused.length === 0 ? 'Added.' : `Not added: ${refused.join('; ')}.`);
};

// Wiring.

for (const t of TASKS) {
  taskSelect.append(new Option(t.title, t.id));
}
for (const l of lines) {
  lineSelect.append(new Option(l.label, l.feature, l.default, l.default));
}
taskSelect.addEventListener('change', () => selectTask(taskSelect.value));
form.addEventListener('submit', event => {
  event.preventDefault();
  void run();
});
command.addEventListener('input', () => {
  edited.hidden = false;
  fitCommand();
});
copyButton.addEventListener('click', () => {
  void copyCommand();
});
command.addEventListener('keydown', event => {
  // Ctrl+Enter or Cmd+Enter runs, as in most code editors; Enter alone
  // starts a new line, for the commands that continue with a backslash.
  if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    void run();
  }
});
upload.addEventListener('change', () => {
  if (upload.files) {
    void add(upload.files);
  }
});
clear.addEventListener('click', () => {
  files.forEach(wipe);
  files = new Map();
  viewer.hidden = true;
  showFiles();
  say('Every file is removed.');
});
viewerClose.addEventListener('click', () => {
  viewer.hidden = true;
});
confirmReplace.addEventListener('click', () => {
  const args = pending;
  closeConfirm();
  if (args) {
    void execute(args);
  }
});
confirmRename.addEventListener('click', () => {
  closeConfirm();
  // Each output field that names an existing file gets the first free name,
  // free also of the names the other fields take.
  const taken = new Set(files.keys());
  for (const field of task.fields) {
    if (field.type !== 'output') {
      continue;
    }
    const name = freeName(values[field.id] ?? '', n => taken.has(n));
    taken.add(name);
    values[field.id] = name;
    const input = document.getElementById(controlId(field));
    if (input instanceof HTMLInputElement) {
      input.value = name;
    }
  }
  writeCommand();
  void run();
});
confirmCancel.addEventListener('click', () => {
  closeConfirm();
  say('Not run: nothing was replaced.');
});

selectTask(taskSelect.value);
showFiles();
runButton.disabled = false;
say('Ready. Nothing leaves this page.');
