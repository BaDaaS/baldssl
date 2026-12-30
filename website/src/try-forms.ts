// The tasks of the try page as forms: each task has typed fields, and
// builds the arguments of one baldssl command from their values, which the
// page shows as the command line it runs (and which can be edited by hand).
// No DOM here: the page renders the fields, and the tests run every task.
//
// Every option a task passes is one baldssl implements, checked by running
// each task through the WASI host (test/forms.test.ts).

import { quote } from './argv.ts';
import { resolve } from './wasi.ts';

/** What a file holds, from its PEM label (RFC 7468 section 2). */
export type FileKind =
  'certificate' | 'request' | 'private key' | 'public key' | 'other';

/** The PEM labels of each kind (RFC 7468, sections 5 to 11). */
const LABELS: readonly [RegExp, FileKind][] = [
  [/^-----BEGIN CERTIFICATE-----$/m, 'certificate'],
  [/^-----BEGIN CERTIFICATE REQUEST-----$/m, 'request'],
  [/^-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----$/m, 'private key'],
  [/^-----BEGIN PUBLIC KEY-----$/m, 'public key'],
];
const latin1 = new TextDecoder('latin1');

/** The kind of a file, from its first PEM label; `other` without one. */
export function kindOf(bytes: Uint8Array): FileKind {
  const text = latin1.decode(bytes);
  return LABELS.find(([label]) => label.test(text))?.[1] ?? 'other';
}

interface FieldBase {
  /** The key of the field's value. */
  id: string;
  label: string;
  /** A line under the field. */
  help?: string;
  /** Shown under "More options", folded at first. */
  advanced?: boolean;
}
/** One of a list, as a dropdown. */
export interface ChoiceField extends FieldBase {
  type: 'choice';
  options: readonly { value: string; label: string }[];
  initial: string;
}
/** A line of text. */
export interface TextField extends FieldBase {
  type: 'text';
  initial: string;
  required: boolean;
  maxLength: number;
  /** What the value must match, and how to say so. */
  pattern?: { regex: RegExp; message: string };
  /** A check beyond the pattern: what is wrong, or null. */
  check?: (value: string) => string | null;
}
/** A whole number in a range. */
export interface NumberField extends FieldBase {
  type: 'number';
  initial: number;
  min: number;
  max: number;
}
/** One of the page's files, of the kinds given. */
export interface FileField extends FieldBase {
  type: 'file';
  accept: readonly FileKind[];
  /** The file to start with when it is there: what the tasks write. */
  prefer: string;
}
/** The name of a file the command writes. */
export interface OutputField extends FieldBase {
  type: 'output';
  initial: string;
}
export type Field =
  ChoiceField | TextField | NumberField | FileField | OutputField;

/** The values of a form, by field id, as the inputs give them. */
export type Values = Readonly<Record<string, string>>;

export interface Task {
  id: string;
  title: string;
  description: string;
  fields: readonly Field[];
  /** The arguments, after the program name, for valid values. */
  build(values: Values): string[];
}

/**
 * The upper bound of a name's attributes (RFC 5280 appendix A.1,
 * `ub-common-name` and `ub-organization-name`).
 */
const NAME_MAX = 64;
/** A country is two letters (RFC 5280 appendix A.1, ISO 3166). */
const COUNTRY_LEN = 2;
/** The longest validity offered: 100 years, in days. */
const DAYS_MAX = 36_500;
/** The longest file name. */
const FILE_NAME_MAX = 255;
/** Control characters, which no field may hold. */
const CONTROL = /[\u0000-\u001f\u007f]/;
/**
 * The upper bounds of the other name attributes (RFC 5280 appendix A.1):
 * `ub-state-name` and `ub-locality-name` (128), `ub-organizational-unit-name`
 * (64), `ub-emailaddress-length` (255, PKCS #9).
 */
const PLACE_MAX = 128;
const EMAIL_MAX = 255;
/** The most subject alternative names offered. */
const SAN_MAX = 20;
/**
 * A DNS name (RFC 1035 section 2.3.1, with digits first as RFC 1123
 * section 2.1 allows), optionally a wildcard as its first label (RFC 6125
 * section 6.4.3).
 */
const DNS_NAME =
  /^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
/**
 * The last label of a DNS name is not all digits (RFC 1123 section 2.1:
 * the highest-level label is alphabetic), which tells a name from an
 * address with a part out of range, such as 256.0.0.1.
 */
const NUMERIC_LAST_LABEL = /(^|\.)[0-9]+$/;
/** The longest DNS name (RFC 1035 section 2.3.4). */
const DNS_NAME_MAX = 253;
/** A dotted IPv4 address (RFC 791), each part 0 to 255. */
const IPV4 =
  /^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/;
/** An email address, as simply as a certificate needs (ASCII). */
const EMAIL = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$/;

/** The value of `id`; every field has one once the form is built. */
const get = (values: Values, id: string): string => {
  const value = values[id];
  if (value === undefined) {
    throw new TypeError(`the form has no value for ${id}`);
  }
  return value;
};

/**
 * `-subj`'s form of a name: `/type=value` per attribute, in order, each
 * value with `\`, `/`, `+` and `=` escaped by a backslash, which `-subj`
 * would otherwise read as syntax (the `req` manual, `-subj`). Empty values
 * are left out.
 */
export function subject(attributes: readonly [string, string][]): string {
  return attributes
    .filter(([, value]) => value !== '')
    .map(([type, value]) => `/${type}=${value.replace(/[\\/+=]/g, '\\$&')}`)
    .join('');
}

const KEY_TYPES = [
  { value: 'P-256', label: 'EC, curve P-256 (the usual choice)' },
  { value: 'P-384', label: 'EC, curve P-384' },
  { value: 'P-521', label: 'EC, curve P-521' },
  { value: 'secp256k1', label: 'EC, curve secp256k1 (Bitcoin and Ethereum)' },
  { value: 'ed25519', label: 'Ed25519' },
  { value: 'ed448', label: 'Ed448' },
] as const;
/** The key types `genpkey` also makes, which agree keys and cannot sign. */
const AGREEMENT_KEY_TYPES = [
  { value: 'x25519', label: 'X25519 (key agreement only)' },
  { value: 'x448', label: 'X448 (key agreement only)' },
] as const;
/** The EdDSA key types, which `-newkey` names alone and which take no digest. */
const EDDSA: readonly string[] = ['ed25519', 'ed448'];
/** The key types named by `-algorithm` alone, with no curve option. */
const NAMED_ALGORITHMS: Record<string, string> = {
  ed25519: 'ED25519',
  ed448: 'ED448',
  x25519: 'X25519',
  x448: 'X448',
};

/** `req -newkey`'s arguments for a key type. */
const newKey = (type: string): string[] =>
  EDDSA.includes(type)
    ? ['-newkey', type]
    : ['-newkey', 'ec', '-pkeyopt', `ec_paramgen_curve:${type}`];

/**
 * The key types `genpkey` makes: those of `req`, RSA, which `req -newkey`
 * does not generate yet, and those that agree keys and cannot sign.
 */
const RSA_2048 = 'rsa-2048';
const GENKEY_TYPES = [
  ...KEY_TYPES,
  { value: RSA_2048, label: 'RSA, 2048 bits' },
  ...AGREEMENT_KEY_TYPES,
] as const;

/** `genpkey`'s arguments for a key type. */
const genKey = (type: string): string[] => {
  if (type === RSA_2048) {
    return ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048'];
  }
  const algorithm = NAMED_ALGORITHMS[type];
  return algorithm !== undefined
    ? ['-algorithm', algorithm]
    : ['-algorithm', 'EC', '-pkeyopt', `ec_paramgen_curve:${type}`];
};

const keyType: ChoiceField = {
  id: 'keyType',
  type: 'choice',
  label: 'Key type',
  options: KEY_TYPES,
  initial: 'P-256',
};
const keyAlgorithm: ChoiceField = {
  id: 'keyAlgorithm',
  type: 'choice',
  label: 'Key type',
  options: GENKEY_TYPES,
  initial: 'P-256',
};
const commonName: TextField = {
  id: 'commonName',
  type: 'text',
  label: 'Common name',
  help: 'Who the certificate is for: a host name, or a name.',
  initial: 'example.com',
  required: true,
  maxLength: NAME_MAX,
};
const organization: TextField = {
  id: 'organization',
  type: 'text',
  label: 'Organization (optional)',
  initial: '',
  required: false,
  maxLength: NAME_MAX,
};
const optionalName = (
  id: string,
  label: string,
  maxLength: number,
): TextField => ({
  id,
  type: 'text',
  label: `${label} (optional)`,
  initial: '',
  required: false,
  maxLength,
  advanced: true,
});
const state = optionalName('state', 'State or province', PLACE_MAX);
const locality = optionalName('locality', 'City or locality', PLACE_MAX);
const unit = optionalName('unit', 'Organizational unit', NAME_MAX);
const email: TextField = {
  ...optionalName('email', 'Email address', EMAIL_MAX),
  pattern: { regex: EMAIL, message: 'an address such as name@example.com' },
};

/** The names of a subject alternative names list, split at commas. */
const sanItems = (value: string): string[] =>
  value
    .split(',')
    .map(s => s.trim())
    .filter(s => s !== '');

/** What is wrong with a list of DNS names and IPv4 addresses, if anything. */
const checkSan = (value: string): string | null => {
  const items = sanItems(value);
  if (items.length > SAN_MAX) {
    return `at most ${SAN_MAX} names`;
  }
  const bad = items.find(
    s =>
      !IPV4.test(s) &&
      !(
        DNS_NAME.test(s) &&
        !NUMERIC_LAST_LABEL.test(s) &&
        s.length <= DNS_NAME_MAX
      ),
  );
  return bad === undefined
    ? null
    : `${bad} is not a DNS name (such as www.example.com) or an IPv4 address`;
};
const altNames: TextField = {
  id: 'altNames',
  type: 'text',
  label: 'Other names (optional)',
  help: 'Subject alternative names: the DNS names and IPv4 addresses it is valid for, separated by commas. Browsers check these, not the common name.',
  initial: '',
  required: false,
  maxLength: SAN_MAX * (DNS_NAME_MAX + 1),
  check: checkSan,
  advanced: true,
};

/** `-addext`'s subjectAltName for the list, or nothing when it is empty. */
const sanArgs = (value: string): string[] => {
  const items = sanItems(value);
  return items.length === 0
    ? []
    : [
        '-addext',
        `subjectAltName=${items.map(s => (IPV4.test(s) ? `IP:${s}` : `DNS:${s}`)).join(',')}`,
      ];
};

/** What a certificate is for, and the extensions that say so. */
const USAGES = {
  // What req -x509 writes without extensions given: basicConstraints
  // critical CA:TRUE, and the key identifiers.
  ca: [],
  tls: [
    '-addext',
    'basicConstraints=critical,CA:FALSE',
    '-addext',
    'keyUsage=critical,digitalSignature',
    '-addext',
    'extendedKeyUsage=serverAuth,clientAuth',
  ],
} as const satisfies Record<string, readonly string[]>;
type Usage = keyof typeof USAGES;
const usage: ChoiceField = {
  id: 'usage',
  type: 'choice',
  label: 'Use',
  options: [
    { value: 'ca', label: 'A certificate authority (CA:TRUE)' },
    {
      value: 'tls',
      label: 'A TLS server or client (CA:FALSE, serverAuth and clientAuth)',
    },
  ],
  initial: 'ca',
  advanced: true,
};
const usageArgs = (value: string): readonly string[] =>
  value in USAGES ? USAGES[value as Usage] : [];

/** The digest of the signature; Ed25519 has its own (RFC 8032). */
const digest: ChoiceField = {
  id: 'digest',
  type: 'choice',
  label: 'Signature digest',
  help: 'Not used with Ed25519 or Ed448, which hash with SHA-512 and SHAKE256 themselves.',
  options: [
    { value: 'sha256', label: 'SHA-256' },
    { value: 'sha384', label: 'SHA-384' },
    { value: 'sha512', label: 'SHA-512' },
  ],
  initial: 'sha256',
  advanced: true,
};
const digestArgs = (keyType: string, value: string): string[] =>
  EDDSA.includes(keyType) ? [] : [`-${value}`];

const country: TextField = {
  id: 'country',
  type: 'text',
  label: 'Country (optional)',
  help: 'Two capital letters, such as BE.',
  initial: '',
  required: false,
  maxLength: COUNTRY_LEN,
  pattern: {
    regex: new RegExp(`^[A-Z]{${COUNTRY_LEN}}$`),
    message: 'two capital letters, such as BE',
  },
};
const days = (initial: number): NumberField => ({
  id: 'days',
  type: 'number',
  label: 'Valid for (days)',
  initial,
  min: 1,
  max: DAYS_MAX,
});
const output = (id: string, label: string, initial: string): OutputField => ({
  id,
  type: 'output',
  label,
  initial,
});
const input = (
  id: string,
  label: string,
  accept: readonly FileKind[],
  prefer: string,
): FileField => ({ id, type: 'file', label, accept, prefer });

/**
 * The names the tasks write, so that each task starts from what the one
 * before it made: a CA, a key, a request for it, the certificate the CA
 * issues for it.
 */
const CA_KEY = 'ca-key.pem';
const CA_CERT = 'ca.crt';
const KEY = 'key.pem';
const REQUEST = 'request.csr';
const ISSUED = 'issued.crt';
/** A public key, as `pkey -pubout` writes it. */
const PUBLIC_KEY = 'pub.pem';
/** A shared secret, as `pkeyutl -derive` writes it. */
const SHARED = 'shared.bin';

/**
 * The subject the name fields give, from the broadest attribute to the
 * narrowest, as OpenSSL's examples write it.
 */
const subjectOf = (v: Values): string =>
  subject([
    ['C', get(v, 'country')],
    ['ST', get(v, 'state')],
    ['L', get(v, 'locality')],
    ['O', get(v, 'organization')],
    ['OU', get(v, 'unit')],
    ['CN', get(v, 'commonName')],
    ['emailAddress', get(v, 'email')],
  ]);

/** The name fields of a certificate or a request. */
const NAME_FIELDS = [
  commonName,
  organization,
  country,
  state,
  locality,
  unit,
  email,
  altNames,
] as const;

export const TASKS: readonly Task[] = [
  {
    id: 'self-signed',
    title: 'Make a self-signed certificate',
    description:
      'A new key and a certificate for it, signed by itself: what a test server, or the root of a private certificate authority, uses.',
    fields: [
      keyType,
      ...NAME_FIELDS,
      days(365),
      output('keyOut', 'Write the key to', CA_KEY),
      output('certOut', 'Write the certificate to', CA_CERT),
      usage,
      digest,
    ],
    build: v => [
      'req',
      '-x509',
      ...newKey(get(v, 'keyType')),
      '-noenc',
      '-keyout',
      get(v, 'keyOut'),
      '-out',
      get(v, 'certOut'),
      '-days',
      get(v, 'days'),
      ...digestArgs(get(v, 'keyType'), get(v, 'digest')),
      '-utf8',
      '-subj',
      subjectOf(v),
      ...sanArgs(get(v, 'altNames')),
      ...usageArgs(get(v, 'usage')),
    ],
  },
  {
    id: 'key',
    title: 'Make a private key',
    description: 'A new private key, in PKCS #8 PEM. The file is a secret.',
    fields: [keyAlgorithm, output('out', 'Write it to', KEY)],
    build: v => [
      'genpkey',
      ...genKey(get(v, 'keyAlgorithm')),
      '-out',
      get(v, 'out'),
    ],
  },
  {
    id: 'request',
    title: 'Make a certificate request',
    description:
      'A request (CSR) for a certificate for a key you have: what you send to a certificate authority.',
    fields: [
      input('key', 'Key', ['private key'], KEY),
      ...NAME_FIELDS,
      output('out', 'Write it to', REQUEST),
    ],
    build: v => [
      'req',
      '-new',
      '-key',
      get(v, 'key'),
      '-utf8',
      '-subj',
      subjectOf(v),
      ...sanArgs(get(v, 'altNames')),
      '-out',
      get(v, 'out'),
    ],
  },
  {
    id: 'sign',
    title: 'Sign a request with a CA',
    description:
      'A certificate for a request, issued by a certificate authority: a self-signed certificate and its key.',
    fields: [
      input('request', 'Request', ['request'], REQUEST),
      input('ca', 'CA certificate', ['certificate'], CA_CERT),
      input('caKey', 'CA key', ['private key'], CA_KEY),
      days(90),
      output('out', 'Write the certificate to', ISSUED),
    ],
    build: v => [
      'x509',
      '-req',
      '-in',
      get(v, 'request'),
      '-CA',
      get(v, 'ca'),
      '-CAkey',
      get(v, 'caKey'),
      '-CAcreateserial',
      '-days',
      get(v, 'days'),
      '-out',
      get(v, 'out'),
    ],
  },
  {
    id: 'verify',
    title: 'Check a certificate against a CA',
    description:
      'Whether a certificate chains to a CA certificate you trust, and is valid today.',
    fields: [
      input('cert', 'Certificate', ['certificate'], ISSUED),
      input('ca', 'Trusted CA certificate', ['certificate'], CA_CERT),
    ],
    build: v => ['verify', '-CAfile', get(v, 'ca'), get(v, 'cert')],
  },
  {
    id: 'read-cert',
    title: 'Read a certificate',
    description: 'What a certificate says.',
    fields: [
      input('file', 'Certificate', ['certificate'], ISSUED),
      {
        id: 'show',
        type: 'choice',
        label: 'Show',
        options: [
          { value: 'text', label: 'Every field' },
          { value: 'names', label: 'Subject and issuer' },
          { value: 'dates', label: 'Validity dates' },
          { value: 'iso-dates', label: 'Validity dates, ISO 8601' },
          { value: 'fingerprint', label: 'SHA-256 fingerprint' },
          { value: 'pubkey', label: 'Public key' },
        ],
        initial: 'text',
      },
    ],
    build: v => {
      const show: Record<string, string[]> = {
        text: ['-text'],
        names: ['-subject', '-issuer'],
        dates: ['-dates'],
        'iso-dates': ['-dates', '-dateopt', 'iso_8601'],
        fingerprint: ['-fingerprint', '-sha256'],
        pubkey: ['-pubkey'],
      };
      return [
        'x509',
        '-in',
        get(v, 'file'),
        '-noout',
        ...(show[get(v, 'show')] ?? []),
      ];
    },
  },
  {
    id: 'read-key',
    title: 'Read a private key',
    description: 'The fields of a private key, or its public key.',
    fields: [
      input('file', 'Key', ['private key'], KEY),
      {
        id: 'show',
        type: 'choice',
        label: 'Show',
        options: [
          { value: 'text', label: 'Every field' },
          { value: 'pubout', label: 'Public key' },
        ],
        initial: 'text',
      },
    ],
    build: v =>
      get(v, 'show') === 'pubout'
        ? ['pkey', '-in', get(v, 'file'), '-pubout']
        : ['pkey', '-in', get(v, 'file'), '-noout', '-text'],
  },
  {
    id: 'public-key',
    title: 'Write a public key',
    description:
      'The public half of a private key, which is safe to share, in its own file.',
    fields: [
      input('file', 'Key', ['private key'], KEY),
      output('out', 'Write it to', PUBLIC_KEY),
    ],
    build: v => [
      'pkey',
      '-in',
      get(v, 'file'),
      '-pubout',
      '-out',
      get(v, 'out'),
    ],
  },
  {
    id: 'derive',
    title: 'Derive a shared secret',
    description:
      "The secret two parties share, from your X25519 or X448 key and the other party's public key of the same type (RFC 7748): make each key with Make a private key, and write the other party's public key with Write a public key.",
    fields: [
      input('key', 'Your key', ['private key'], KEY),
      input('peer', "The other party's public key", ['public key'], PUBLIC_KEY),
      {
        id: 'written',
        type: 'choice',
        label: 'Written as',
        options: [
          { value: 'raw', label: 'The bytes themselves' },
          { value: 'hexdump', label: 'A hex dump' },
        ],
        initial: 'raw',
      },
      output('out', 'Write it to', SHARED),
    ],
    build: v => [
      'pkeyutl',
      '-derive',
      '-inkey',
      get(v, 'key'),
      '-peerkey',
      get(v, 'peer'),
      ...(get(v, 'written') === 'hexdump' ? ['-hexdump'] : []),
      '-out',
      get(v, 'out'),
    ],
  },
  {
    id: 'read-request',
    title: 'Read a certificate request',
    description: 'What a certificate request asks for.',
    fields: [input('file', 'Request', ['request'], REQUEST)],
    build: v => ['req', '-in', get(v, 'file'), '-noout', '-text'],
  },
];

/** The page's files, by name, as the file fields see them. */
export type Catalog = ReadonlyMap<string, FileKind>;

/** The files a field accepts, in name order. */
export function choicesFor(field: FileField, files: Catalog): string[] {
  return [...files]
    .filter(([, kind]) => field.accept.includes(kind))
    .map(([name]) => name)
    .sort();
}

/**
 * The starting values of a task: each field's own, and for a file its
 * preferred file when it is there, the first otherwise.
 */
export function initialValues(
  task: Task,
  files: Catalog,
): Record<string, string> {
  const values: Record<string, string> = {};
  for (const field of task.fields) {
    switch (field.type) {
      case 'choice':
      case 'text':
      case 'output':
        values[field.id] = field.initial;
        break;
      case 'number':
        values[field.id] = String(field.initial);
        break;
      case 'file': {
        const names = choicesFor(field, files);
        values[field.id] = names.includes(field.prefer)
          ? field.prefer
          : (names[0] ?? '');
        break;
      }
    }
  }
  return values;
}

/** What is wrong with one field's value; null if nothing. */
export function problem(
  field: Field,
  value: string,
  files: Catalog,
): string | null {
  switch (field.type) {
    case 'choice':
      return field.options.some(o => o.value === value)
        ? null
        : 'pick one of the list';
    case 'text':
      if (value === '') {
        return field.required ? 'required' : null;
      }
      if (CONTROL.test(value)) {
        return 'no control characters';
      }
      if ([...value].length > field.maxLength) {
        return `at most ${field.maxLength} characters`;
      }
      if (field.pattern && !field.pattern.regex.test(value)) {
        return field.pattern.message;
      }
      return field.check?.(value) ?? null;
    case 'number': {
      const n = Number(value);
      return Number.isInteger(n) && n >= field.min && n <= field.max
        ? null
        : `a whole number from ${field.min} to ${field.max}`;
    }
    case 'file':
      return choicesFor(field, files).includes(value)
        ? null
        : `add or make a ${field.accept.join(' or ')} first`;
    case 'output':
      return value !== '' &&
        value.length <= FILE_NAME_MAX &&
        !CONTROL.test(value) &&
        resolve('', value) === value &&
        !value.includes('/') &&
        !value.startsWith('-')
        ? null
        : 'a plain file name, such as key.pem, not starting with -';
  }
}

/** Every field's problem, by field id; empty when the form is valid. */
export function problems(
  task: Task,
  values: Values,
  files: Catalog,
): Map<string, string> {
  const out = new Map<string, string>();
  for (const field of task.fields) {
    const p = problem(field, values[field.id] ?? '', files);
    if (p !== null) {
      out.set(field.id, p);
    }
  }
  return out;
}

/** The program name the page shows. */
const PROGRAM = 'baldssl';
/** A command longer than this is shown one option per line. */
const WRAP_AT = 72;
/** A line continuation, and the indent of the next line. */
const CONTINUATION = ' \\\n  ';

/**
 * The command line of `args`, as the page shows it: `baldssl`, then each
 * argument quoted (src/argv.ts), one option and its values per line when it
 * is long. `split` reads it back to `args` (tested).
 */
export function display(args: readonly string[]): string {
  const groups: string[][] = [];
  for (const arg of args) {
    const last = groups[groups.length - 1];
    if (last === undefined || arg.startsWith('-')) {
      groups.push([arg]);
    } else {
      last.push(arg);
    }
  }
  const words = groups.map(g => g.map(quote).join(' '));
  const line = `${PROGRAM} ${words.join(' ')}`;
  return line.length <= WRAP_AT
    ? line
    : `${PROGRAM} ${words.join(CONTINUATION)}`;
}

/** The options whose value is a file the command writes. */
const OUTPUT_OPTIONS = new Set(['-out', '-keyout']);

/** The files `args` writes, by the options that name them. */
export function outputsOf(args: readonly string[]): string[] {
  return args.flatMap((arg, i) => {
    const next = args[i + 1];
    return OUTPUT_OPTIONS.has(arg) && next !== undefined ? [next] : [];
  });
}

/** The first number a free name tries. */
const FIRST_FREE = 2;

/**
 * A name like `name` that `taken` does not hold: `name` itself if it is
 * free, otherwise the number before the extension counted up from 2
 * (`ca.crt`, `ca-2.crt`, `ca-3.crt`).
 */
export function freeName(name: string, taken: (n: string) => boolean): string {
  if (!taken(name)) {
    return name;
  }
  const dot = name.lastIndexOf('.');
  const [stem, ext] =
    dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
  for (let n = FIRST_FREE; ; n++) {
    const candidate = `${stem}-${n}${ext}`;
    if (!taken(candidate)) {
      return candidate;
    }
  }
}
