// The command line of the page, split into arguments as bash would split
// it, without a shell: quotes and escapes are honoured, so the commands the
// website shows paste in as they are (including their backslash-newline
// continuations), and everything a shell would do beyond splitting is
// refused rather than silently passed on as an argument.
//
// The quoting rules are those of bash (the Bash Reference Manual, section
// 3.1.2, "Quoting",
// https://www.gnu.org/software/bash/manual/html_node/Quoting.html):
//
// - outside quotes, a backslash keeps the next character literally, and a
//   backslash before a newline removes both (a line continuation);
// - within single quotes every character is literal, up to the next
//   single quote;
// - within double quotes a backslash escapes only `$`, a backquote, `"`,
//   `\` and a newline (removed with it); before anything else it is
//   literal. A `$` or a backquote inside double quotes would expand, so it
//   is refused unless escaped.
//
// Refused, as `ArgvError`: the operators and expansions of a shell outside
// quotes (`|`, `&`, `;`, `<`, `>`, `$`, a backquote), a comment, a second
// command (an unescaped newline), an unterminated quote, and a NUL, which
// no argument of a process can hold.
//
// A leading `openssl` or `baldssl` names the program and is dropped.

/** Why a command line was refused. */
export class ArgvError extends Error {
  override readonly name = 'ArgvError';
}

/** Characters that separate arguments outside quotes (bash's blanks). */
const BLANKS = new Set([' ', '\t']);
/** The operators and expansions a shell would act on outside quotes. */
const SHELL_SYNTAX = new Set(['|', '&', ';', '<', '>', '$', '`', '(', ')']);
/** Inside double quotes: what a backslash escapes. */
const ESCAPABLE_IN_DOUBLE = new Set(['$', '`', '"', '\\', '\n']);
/** Inside double quotes: what would expand. */
const EXPANDS_IN_DOUBLE = new Set(['$', '`']);
/** The program names a pasted command may start with. */
const PROGRAMS = new Set(['openssl', 'baldssl']);
/** The character that starts a comment at the start of a word. */
const COMMENT = '#';
const NUL = '\0';
const NEWLINE = '\n';
const BACKSLASH = '\\';
const SINGLE = "'";
const DOUBLE = '"';

/** The arguments of `line`, without the program name. */
export function split(line: string): string[] {
  if (line.includes(NUL)) {
    throw new ArgvError('an argument cannot contain a NUL character');
  }
  const args: string[] = [];
  // The current word, and whether one has started (`''` is a word).
  let word = '';
  let inWord = false;
  let i = 0;
  const next = (): string | undefined => line[i++];
  const end = (): void => {
    if (inWord) {
      args.push(word);
    }
    word = '';
    inWord = false;
  };
  for (let c = next(); c !== undefined; c = next()) {
    if (BLANKS.has(c)) {
      end();
    } else if (c === NEWLINE) {
      end();
      if (line.slice(i).trim() !== '') {
        throw new ArgvError(
          'one command at a time: end a line with \\ to continue it',
        );
      }
    } else if (c === BACKSLASH) {
      const escaped = next();
      if (escaped === undefined) {
        throw new ArgvError('a backslash at the end escapes nothing');
      }
      if (escaped !== NEWLINE) {
        word += escaped;
        inWord = true;
      }
    } else if (c === SINGLE) {
      const close = line.indexOf(SINGLE, i);
      if (close < 0) {
        throw new ArgvError('a single quote is not closed');
      }
      word += line.slice(i, close);
      inWord = true;
      i = close + 1;
    } else if (c === DOUBLE) {
      inWord = true;
      for (let d = next(); d !== DOUBLE; d = next()) {
        if (d === undefined) {
          throw new ArgvError('a double quote is not closed');
        }
        if (d === BACKSLASH && ESCAPABLE_IN_DOUBLE.has(line[i] ?? '')) {
          const escaped = next() ?? '';
          word += escaped === NEWLINE ? '' : escaped;
        } else if (EXPANDS_IN_DOUBLE.has(d)) {
          throw new ArgvError(
            `${d} would expand in a shell: escape it as \\${d}, or use single quotes`,
          );
        } else {
          word += d;
        }
      }
    } else if (SHELL_SYNTAX.has(c)) {
      throw new ArgvError(
        `${c} is shell syntax: this page runs one command, without a shell ` +
          '(no pipes, redirections or expansions); quote it to pass it',
      );
    } else if (c === COMMENT && !inWord) {
      throw new ArgvError('# starts a comment in a shell: quote it to pass it');
    } else {
      word += c;
      inWord = true;
    }
  }
  end();
  const [first, ...rest] = args;
  return first !== undefined && PROGRAMS.has(first) ? rest : args;
}

/** Characters an argument may hold unquoted, keeping it one word. */
const SAFE = /^[A-Za-z0-9_@%+=:,./-]+$/;

/**
 * `arg` written so that `split` gives it back: as it is when it is safe,
 * in single quotes otherwise, a single quote inside closing, escaping and
 * reopening them. The law, tested: after a program name,
 * `split('openssl ' + args.map(quote).join(' '))` equals `args`, for every
 * list of arguments without NUL (the program name is there because `split`
 * drops a leading one, which an argument list may also start with).
 */
export function quote(arg: string): string {
  return SAFE.test(arg) ? arg : `'${arg.replaceAll(SINGLE, `'\\''`)}'`;
}
