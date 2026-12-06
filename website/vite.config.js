// Plain HTML + Tailwind CSS v4, built with Vite. The only build-time logic
// is the plugins below, which render the command tables, the Common tasks and
// the Building blocks from src/*.json into static HTML, with links to the
// issues tracking each item (src/tracking.json); insert the header and the
// footer every page shares; and, for the page that runs baldssl in the
// browser (try.html), add the WASI build with its SHA-256 and the page's
// Content-Security-Policy.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

const commandsPath = fileURLToPath(
  new URL('./src/commands.json', import.meta.url),
);
const primitivesPath = fileURLToPath(
  new URL('./src/primitives.json', import.meta.url),
);
const examplesPath = fileURLToPath(
  new URL('./src/examples.json', import.meta.url),
);
const platformsPath = fileURLToPath(
  new URL('./src/platforms.json', import.meta.url),
);
const practicesPath = fileURLToPath(
  new URL('./src/practices.json', import.meta.url),
);
const trackingPath = fileURLToPath(
  new URL('./src/tracking.json', import.meta.url),
);

const headerPath = fileURLToPath(new URL('./src/header.html', import.meta.url));
const footerPath = fileURLToPath(new URL('./src/footer.html', import.meta.url));
// The release lines try.html offers (src/lines.json), each a WASI build of
// the CLI in target/website-wasm/<feature>.wasm (`make website-wasm`).
const linesPath = fileURLToPath(new URL('./src/lines.json', import.meta.url));
const wasmPathOf = feature =>
  fileURLToPath(
    new URL(`../target/website-wasm/${feature}.wasm`, import.meta.url),
  );

const ISSUES = 'https://github.com/BaDaaS/baldssl/issues/';

// The issues tracking each command, task and building block
// (src/tracking.json), read once per build. `section` is commands, tasks or
// primitives.
const tracking = section =>
  JSON.parse(readFileSync(trackingPath, 'utf8'))[section];

// A "Tracked in" note with a link to each issue, or nothing.
const issueLinks = (numbers = []) =>
  numbers.length === 0
    ? ''
    : `<span class="text-xs text-muted">Tracked in ${numbers
        .map(
          n =>
            `<a href="${ISSUES}${n}" class="rounded-md font-medium text-primary hover:underline focus-visible:ring-2 focus-visible:ring-focus focus-visible:outline-none">#${n}</a>`,
        )
        .join(', ')}</span>`;

// Every id in tracking.json must exist, and every item must have at least
// one issue, whatever its status, so that each can be picked up and
// followed: the build fails otherwise.
const checkTracking = (section, items, id) => {
  const issues = tracking(section);
  const ids = new Set(items.map(id));
  const unknown = Object.keys(issues).filter(k => !ids.has(k));
  if (unknown.length > 0) {
    throw new Error(`tracking.json ${section}: unknown ${unknown.join(', ')}`);
  }
  const missing = items.filter(i => !issues[id(i)]?.length).map(id);
  if (missing.length > 0) {
    throw new Error(
      `tracking.json ${section}: no issue for ${missing.join(', ')}`,
    );
  }
  return issues;
};

const escapeHtml = s =>
  s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');

// `code` spans in descriptions and notes.
const inline = s =>
  escapeHtml(s).replace(
    /`([^`]+)`/g,
    '<code class="font-mono text-foreground">$1</code>',
  );

// Status badge: one definition, used for every row.
const STATUS = {
  supported: ['Supported', 'bg-success-subtle text-success'],
  partial: ['Partial', 'bg-warning-subtle text-warning'],
  planned: ['Planned', 'bg-info-subtle text-info'],
  'not-started': ['Not yet', 'bg-muted-subtle text-muted'],
};

const badge = status => {
  const [label, colors] = STATUS[status];
  return `<span class="inline-flex rounded-md px-2 py-0.5 text-xs font-medium whitespace-nowrap ${colors}">${label}</span>`;
};

const availability = versions =>
  versions.length === 2
    ? '<span class="text-muted">3.5, 4.1</span>'
    : `<span class="font-medium text-foreground">${versions[0]} only</span>`;

// On small screens the OpenSSL and Notes columns fold into a line under the
// description, so the status column stays visible without scrolling.
const standardRows = (commands, issues) =>
  commands
    .map(c => {
      const links = issueLinks(issues[c.name]);
      return `<tr class="border-t border-border align-top">
  <td class="py-3 pr-3 font-mono text-sm font-medium whitespace-nowrap text-foreground">${escapeHtml(c.name)}</td>
  <td class="py-3 pr-3 text-sm text-muted">${inline(c.description)}<span class="mt-1 block text-xs sm:hidden">OpenSSL ${availability(c.openssl)}${c.note ? `. ${inline(c.note)}` : ''}</span>${links ? `<span class="mt-1 block sm:hidden">${links}</span>` : ''}</td>
  <td class="hidden py-3 pr-4 text-sm whitespace-nowrap sm:table-cell">${availability(c.openssl)}</td>
  <td class="py-3 pr-3">${badge(c.status)}</td>
  <td class="hidden py-3 text-sm text-muted sm:table-cell">${inline(c.note)}${links ? `<span class="mt-1 block">${links}</span>` : ''}</td>
</tr>`;
    })
    .join('\n');

const shortcutRows = (commands, issues) =>
  commands
    .map(
      c => `<tr class="border-t border-border">
  <td class="py-2 pr-4 font-mono text-sm text-foreground">${escapeHtml(c.name)}</td>
  <td class="py-2 pr-4 text-sm text-muted">${inline(c.description)}${issues[c.name] ? `<span class="mt-1 block">${issueLinks(issues[c.name])}</span>` : ''}</td>
  <td class="py-2">${badge(c.status)}</td>
</tr>`,
    )
    .join('\n');

// The program name `openssl`, where the shell runs it; the baldssl variant of
// a task replaces it (scripts/checks/website_examples.py runs both).
const PROGRAM = /(?<![\w./-])openssl(?= )/g;

// A command block: a header with the copy button (shown by src/copy.js), and
// the command exactly as CI runs it, one displayed line per entry of `lines`.
// With `tools`, the block holds one <code> per tool, for the toggle.
const codeBlock = (lines, tools = null) => {
  const text = lines.join('\n');
  const codes = tools
    ? tools
        .map(
          (tool, i) =>
            `<code data-tool="${tool}"${i > 0 ? ' hidden' : ''}>${escapeHtml(
              tool === 'baldssl' ? text.replace(PROGRAM, 'baldssl') : text,
            )}</code>`,
        )
        .join('')
    : `<code>${escapeHtml(text)}</code>`;
  return `<div class="min-w-0 overflow-hidden rounded-lg border border-border bg-background">
  <div class="flex items-center justify-between border-b border-border px-3 py-1.5">
    <span class="font-mono text-xs text-muted">bash</span>
    <button type="button" data-copy hidden class="rounded-md px-2 py-0.5 text-xs font-medium text-muted transition-colors duration-200 hover:text-foreground focus-visible:ring-2 focus-visible:ring-focus focus-visible:outline-none">Copy</button>
  </div>
  <pre class="overflow-x-auto px-3 py-3 font-mono text-xs leading-relaxed text-foreground sm:px-4 sm:text-sm">${codes}</pre>
</div>`;
};

const TASK_STATUS = {
  supported: ['baldssl: supported', 'bg-success-subtle text-success'],
  'not-yet': ['baldssl: not yet', 'bg-muted-subtle text-muted'],
};

const taskCard = (ex, issues) => {
  const [label, colors] = TASK_STATUS[ex.status];
  return `<article class="flex min-w-0 flex-col rounded-lg border border-border bg-surface p-4 sm:p-6">
  <div class="flex items-start justify-between gap-3">
    <h3 class="font-semibold">${escapeHtml(ex.title)}</h3>
    <span class="inline-flex shrink-0 rounded-md px-2 py-0.5 text-xs font-medium whitespace-nowrap ${colors}">${label}</span>
  </div>
  <p class="mt-2 text-sm text-muted">${inline(ex.explanation)}</p>
  <div class="mt-4">${codeBlock(ex.lines, ['openssl', 'baldssl'])}</div>${issues[ex.id] ? `\n  <p class="mt-3">${issueLinks(issues[ex.id])}</p>` : ''}
</article>`;
};

// The openssl / baldssl switch of the Common tasks section (src/copy.js).
const toolToggle = `<div role="group" aria-label="Show the commands for" data-tool-toggle hidden class="inline-flex shrink-0 rounded-lg border border-border bg-surface p-0.5 text-sm font-medium">
  ${['openssl', 'baldssl']
    .map(
      (tool, i) =>
        `<button type="button" data-tool-choice="${tool}" aria-pressed="${i === 0}" class="rounded-md px-3 py-1 font-mono text-muted transition-colors duration-200 hover:text-foreground focus-visible:ring-2 focus-visible:ring-focus focus-visible:outline-none aria-pressed:bg-primary aria-pressed:text-on-primary">${tool}</button>`,
    )
    .join('')}
</div>`;

function examples() {
  return {
    name: 'baldssl-examples',
    configureServer(server) {
      server.watcher.add(examplesPath);
      server.watcher.add(trackingPath);
    },
    transformIndexHtml(html) {
      const list = JSON.parse(readFileSync(examplesPath, 'utf8')).examples;
      const issues = checkTracking(
        'tasks',
        list.filter(e => e.section === 'tasks'),
        e => e.id,
      );
      let out = html.replace('<!-- tasks:toggle -->', toolToggle).replace(
        '<!-- tasks -->',
        list
          .filter(e => e.section === 'tasks')
          .map(ex => taskCard(ex, issues))
          .join('\n'),
      );
      for (const ex of list) {
        out = out.replaceAll(`<!-- example:${ex.id} -->`, codeBlock(ex.lines));
      }
      const left = out.match(/<!-- (example:[\w-]+|tasks[\w:-]*) -->/);
      if (left) {
        throw new Error(`unknown example placeholder ${left[0]}`);
      }
      return out;
    },
  };
}

const PRIMITIVE_STATUS = {
  implemented: ['Implemented', 'bg-success-subtle text-success'],
  'in-progress': ['In progress', 'bg-warning-subtle text-warning'],
  planned: ['Planned', 'bg-info-subtle text-info'],
};

// The "Building blocks" table, from src/primitives.json.
function primitives() {
  return {
    name: 'baldssl-primitives',
    configureServer(server) {
      server.watcher.add(primitivesPath);
      server.watcher.add(trackingPath);
    },
    transformIndexHtml(html) {
      const list = JSON.parse(readFileSync(primitivesPath, 'utf8')).primitives;
      const issues = checkTracking('primitives', list, p => p.id);
      const rows = list
        .map(p => {
          const [label, colors] = PRIMITIVE_STATUS[p.status];
          const link = p.link
            ? `<a href="${escapeHtml(p.link)}" class="mt-1 inline-block rounded-md text-xs font-medium text-primary hover:underline focus-visible:ring-2 focus-visible:ring-focus focus-visible:outline-none">Pull request ${escapeHtml(p.link.split('/').pop())}</a>`
            : '';
          return `<tr class="border-t border-border align-top">
  <td class="py-3 pr-3 text-sm"><span class="font-medium text-foreground">${escapeHtml(p.name)}</span><span class="mt-1 block text-muted">${inline(p.purpose)}</span>${link}${issues[p.id] ? `<span class="mt-1 block">${issueLinks(issues[p.id])}</span>` : ''}</td>
  <td class="py-3"><span class="inline-flex rounded-md px-2 py-0.5 text-xs font-medium whitespace-nowrap ${colors}">${label}</span></td>
</tr>`;
        })
        .join('\n');
      return html.replace('<!-- primitives -->', rows);
    },
  };
}

// The "Platforms" table, from src/platforms.json, the file CI also builds the
// os-rng matrices from (scripts/ci/platform_matrix.py).
function platforms() {
  return {
    name: 'baldssl-platforms',
    configureServer(server) {
      server.watcher.add(platformsPath);
    },
    transformIndexHtml(html) {
      const list = JSON.parse(readFileSync(platformsPath, 'utf8')).platforms;
      const rows = list
        .map(p => {
          const versions = p.versions
            .map(v =>
              v.expect === 'link-fail'
                ? `<li class="text-muted">${escapeHtml(v.name)}${v.libc ? `, ${escapeHtml(v.libc)}` : ''}: below the minimum, must fail to link</li>`
                : `<li>${escapeHtml(v.name)}${v.libc ? `, ${escapeHtml(v.libc)}` : ''}</li>`,
            )
            .join('');
          return `<tr class="border-t border-border align-top">
  <td class="py-3 pr-3 text-sm"><span class="font-medium text-foreground">${escapeHtml(p.name)}</span>${p.minimum ? `<span class="mt-1 block text-muted">From ${escapeHtml(p.minimum)}</span>` : ''}<span class="mt-1 block text-xs text-muted">${escapeHtml(p.how)}</span></td>
  <td class="py-3 text-sm"><ul class="space-y-1 text-foreground">${versions}</ul></td>
</tr>`;
        })
        .join('\n');
      return html.replace('<!-- platforms -->', rows);
    },
  };
}

// The "Engineering practices" list, from src/practices.json; the README lists
// the same titles (scripts/checks/practices.py).
function practices() {
  return {
    name: 'baldssl-practices',
    configureServer(server) {
      server.watcher.add(practicesPath);
    },
    transformIndexHtml(html) {
      const list = JSON.parse(readFileSync(practicesPath, 'utf8')).practices;
      const items = list
        .map(
          p => `<div class="min-w-0 rounded-lg border border-border p-4 sm:p-6">
  <h3 class="font-semibold">${escapeHtml(p.title)}</h3>
  <p class="mt-2 text-sm text-muted">${escapeHtml(p.what)}</p>
  <p class="mt-2 text-xs text-muted"><span class="font-medium text-foreground">Checked by:</span> ${escapeHtml(p.check)}</p>
</div>`,
        )
        .join('\n');
      return html.replace('<!-- practices -->', items);
    },
  };
}

function commandTables() {
  return {
    name: 'baldssl-command-tables',
    configureServer(server) {
      server.watcher.add(commandsPath);
      server.watcher.add(trackingPath);
    },
    transformIndexHtml(html) {
      const { commands } = JSON.parse(readFileSync(commandsPath, 'utf8'));
      const of = kind => commands.filter(c => c.kind === kind);
      const standard = of('standard');
      const issues = checkTracking('commands', commands, c => c.name);
      const count = s => commands.filter(c => c.status === s).length;
      const summary =
        `${commands.length} commands: ${count('supported')} supported, ` +
        `${count('partial')} partial, ${count('planned')} planned, ` +
        `${count('not-started')} not started.`;
      return html
        .replace('<!-- commands:summary -->', escapeHtml(summary))
        .replace('<!-- commands:standard -->', standardRows(standard, issues))
        .replace('<!-- commands:standard-count -->', String(standard.length))
        .replace('<!-- commands:digest -->', shortcutRows(of('digest'), issues))
        .replace(
          '<!-- commands:cipher -->',
          shortcutRows(of('cipher'), issues),
        );
    },
  };
}

// The header and the footer of every page (src/header.html and
// src/footer.html), written once. Before Vite's own HTML processing, so the
// images they name are bundled as in the page itself.
function layout() {
  return {
    name: 'baldssl-layout',
    configureServer(server) {
      server.watcher.add(headerPath);
      server.watcher.add(footerPath);
    },
    transformIndexHtml: {
      order: 'pre',
      handler(html) {
        const part = path =>
          readFileSync(path, 'utf8').replace(/^<!--[^]*?-->\n/, '');
        return html
          .replace('<!-- header -->', part(headerPath))
          .replace('<!-- footer -->', part(footerPath));
      },
    },
  };
}

// The WASI builds, one per release line, as the module
// `virtual:baldssl-wasm` (src/env.d.ts): each line's URL and SHA-256, which
// try.ts checks before compiling it. Each file is named by its hash, so a
// page and the modules it was built with are always served together. In
// development they are served from target/, as built.
const WASM_MODULE = 'virtual:baldssl-wasm';
const RESOLVED_WASM_MODULE = `\0${WASM_MODULE}`;
// Hexadecimal digits of the SHA-256 in the file name.
const WASM_NAME_DIGITS = 16;

function baldsslWasm() {
  let command = 'serve';
  const read = feature => {
    const path = wasmPathOf(feature);
    try {
      return readFileSync(path);
    } catch {
      throw new Error(`${path} is missing: run make website-wasm first`);
    }
  };
  const name = bytes => {
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    return {
      sha256,
      file: `assets/baldssl-${sha256.slice(0, WASM_NAME_DIGITS)}.wasm`,
    };
  };
  const lines = () => {
    const list = JSON.parse(readFileSync(linesPath, 'utf8')).lines;
    if (list.filter(l => l.default).length !== 1) {
      throw new Error('src/lines.json: exactly one line must be the default');
    }
    return list;
  };
  return {
    name: 'baldssl-wasm',
    configResolved(config) {
      command = config.command;
    },
    configureServer(server) {
      server.watcher.add(linesPath);
      server.middlewares.use((req, res, next) => {
        for (const { feature } of lines()) {
          const bytes = read(feature);
          if (req.url?.endsWith(`/${name(bytes).file}`)) {
            res.setHeader('Content-Type', 'application/wasm');
            res.end(bytes);
            return;
          }
        }
        next();
      });
    },
    resolveId(id) {
      return id === WASM_MODULE ? RESOLVED_WASM_MODULE : null;
    },
    load(id) {
      if (id !== RESOLVED_WASM_MODULE) {
        return null;
      }
      const out = lines().map(({ feature, label, default: isDefault }) => {
        const bytes = read(feature);
        const { sha256, file } = name(bytes);
        if (command === 'build') {
          this.emitFile({ type: 'asset', fileName: file, source: bytes });
        }
        return { feature, label, default: isDefault, url: file, sha256 };
      });
      return `export const lines = ${JSON.stringify(out)};\n`;
    },
  };
}

// The icons and the link-preview tags of each page, written once. The
// icons are the set of "How to Favicon in 2021", Evil Martians,
// https://evilmartians.com/chronicles/how-to-favicon-in-2021-six-files-that-fit-most-needs:
// an SVG, an ICO marked 32x32 so that Chrome still prefers the SVG, and a
// 180 by 180 PNG for Apple devices. The previews are the Open Graph
// protocol, https://ogp.me/, which Slack, Mastodon, LinkedIn and others
// read, and X's large summary card,
// https://developer.x.com/en/docs/x-for-websites/cards/overview/summary-card-with-large-image.
// Their title and description are the page's own <title> and description,
// so the two cannot differ. The files are in public/, served unhashed at
// the root of the site; the raster ones were rendered once from the SVGs
// by scripts/website/icons.sh, and are committed.
// After Vite's HTML processing, which would otherwise look for them next to
// the page.
const SITE = 'https://badaas.be/baldssl/';
const PUBLIC_DIR = fileURLToPath(new URL('./public/', import.meta.url));
const ICONS = [
  '<link rel="icon" href="./favicon.ico" sizes="32x32" />',
  '<link rel="icon" href="./favicon.svg" type="image/svg+xml" />',
  '<link rel="apple-touch-icon" href="./apple-touch-icon.png" />',
];
/** The preview image: its file in public/ and its size in pixels. */
const SOCIAL = { file: 'social.png', width: 1200, height: 630 };
const PUBLIC_FILES = [
  'favicon.ico',
  'favicon.svg',
  'apple-touch-icon.png',
  SOCIAL.file,
];

const pageMeta = () => ({
  name: 'baldssl-page-meta',
  buildStart() {
    for (const file of PUBLIC_FILES) {
      readFileSync(`${PUBLIC_DIR}${file}`);
    }
  },
  transformIndexHtml(html, { path }) {
    const page = path.split('/').pop();
    const title = html.match(/<title>([^<]*)<\/title>/)?.[1];
    const description = html.match(
      /<meta\s+name="description"\s+content="([^"]*)"/,
    )?.[1];
    if (!html.includes('<!-- meta -->') || !title || !description) {
      throw new Error(
        `${page}: needs a <title>, a description and <!-- meta -->`,
      );
    }
    const url = page === 'index.html' ? SITE : `${SITE}${page}`;
    const tags = [
      ...ICONS,
      '<meta property="og:type" content="website" />',
      '<meta property="og:site_name" content="baldssl" />',
      `<meta property="og:url" content="${url}" />`,
      `<meta property="og:title" content="${title}" />`,
      `<meta property="og:description" content="${description}" />`,
      `<meta property="og:image" content="${SITE}${SOCIAL.file}" />`,
      `<meta property="og:image:width" content="${SOCIAL.width}" />`,
      `<meta property="og:image:height" content="${SOCIAL.height}" />`,
      '<meta property="og:image:alt" content="The baldssl logo" />',
      '<meta name="twitter:card" content="summary_large_image" />',
    ];
    return html.replace('<!-- meta -->', tags.join('\n    '));
  },
});

// The Content-Security-Policy of each page, as a <meta> element (GitHub
// Pages sets no headers), in the built site only: the development server
// injects inline styles and scripts. CSP Level 3,
// https://www.w3.org/TR/CSP3/, and Trusted Types,
// https://w3c.github.io/trusted-types/dist/spec/.
//
// - Scripts, styles and images come from the site itself (images also as
//   the data: URLs Vite inlines small files as), with no inline script.
// - try.html may fetch from the site (its module) and compile WebAssembly
//   ('wasm-unsafe-eval'); index.html may fetch nothing.
// - Script sinks take Trusted Types only, and the one policy allowed names
//   the Worker's script (src/try.ts), so no string becomes a script.
// - No plugins, no <base>, no form submission anywhere.
const POLICY = {
  common: [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ],
  'index.html': ["connect-src 'none'"],
  'try.html': [
    "script-src 'self' 'wasm-unsafe-eval'",
    "worker-src 'self'",
    "connect-src 'self'",
    "require-trusted-types-for 'script'",
    'trusted-types baldssl-worker',
  ],
};

const policyFor = page => {
  const own = POLICY[page];
  if (!own) {
    throw new Error(`no Content-Security-Policy for ${page}`);
  }
  const directives = new Map();
  for (const d of [...POLICY.common, ...own]) {
    directives.set(d.split(' ')[0], d);
  }
  return [...directives.values()].join('; ');
};

function contentSecurityPolicy() {
  return {
    name: 'baldssl-csp',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler(html, { path }) {
        const page = path.split('/').pop();
        if (!html.includes('<!-- csp -->')) {
          throw new Error(`${page}: no <!-- csp --> placeholder`);
        }
        return html.replace(
          '<!-- csp -->',
          `<meta http-equiv="Content-Security-Policy" content="${policyFor(page)}" />`,
        );
      },
    },
  };
}

export default defineConfig({
  // Relative URLs: the site is served from /baldssl/ on GitHub Pages.
  base: './',
  build: {
    rolldownOptions: {
      input: {
        index: fileURLToPath(new URL('./index.html', import.meta.url)),
        try: fileURLToPath(new URL('./try.html', import.meta.url)),
      },
    },
    // The polyfill fetches the preloaded modules itself, which index.html's
    // policy forbids; every browser the site supports preloads natively.
    modulePreload: { polyfill: false },
  },
  plugins: [
    layout(),
    baldsslWasm(),
    pageMeta(),
    contentSecurityPolicy(),
    tailwindcss(),
    commandTables(),
    examples(),
    primitives(),
    platforms(),
    practices(),
  ],
});
