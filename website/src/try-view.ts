// What a file holds, for the viewer of the try page: its text, when it is
// UTF-8 text (a PEM file), or a hex dump (a DER file, any binary), at most
// VIEW_LIMIT bytes of it.

/** The most bytes the viewer shows. */
export const VIEW_LIMIT = 64 * 1024;
/** Bytes per line of a hex dump, and their grouping. */
const PER_LINE = 16;
const GROUP = 8;
/** Hex digits of an offset and of a byte. */
const OFFSET_DIGITS = 8;
const BYTE_DIGITS = 2;
const HEX = 16;
/** The printable ASCII range a dump shows as characters. */
const PRINTABLE_FIRST = 0x20;
const PRINTABLE_LAST = 0x7e;
/** What a dump shows for any other byte. */
const UNPRINTABLE = '.';
/** Control characters other than tab, line feed and carriage return. */
const BINARY_CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

/** A file as the viewer shows it. */
export interface View {
  /** `text` for UTF-8 text without control characters, `hex` otherwise. */
  form: 'text' | 'hex';
  content: string;
  /** Whether bytes beyond VIEW_LIMIT are left out. */
  truncated: boolean;
}

/** One line of a dump: offset, 16 bytes in hexadecimal, their characters. */
const dumpLine = (bytes: Uint8Array, offset: number): string => {
  const line = bytes.subarray(offset, offset + PER_LINE);
  const hex = [...line]
    .map(
      (b, i) =>
        (i === GROUP ? ' ' : '') + b.toString(HEX).padStart(BYTE_DIGITS, '0'),
    )
    .join(' ')
    .padEnd(PER_LINE * (BYTE_DIGITS + 1) + 1);
  const chars = [...line]
    .map(b =>
      b >= PRINTABLE_FIRST && b <= PRINTABLE_LAST
        ? String.fromCharCode(b)
        : UNPRINTABLE,
    )
    .join('');
  return `${offset.toString(HEX).padStart(OFFSET_DIGITS, '0')}  ${hex} |${chars}|`;
};

/** A hex dump of `bytes`, as `hexdump -C` lays it out. */
export function hexdump(bytes: Uint8Array): string {
  const lines: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += PER_LINE) {
    lines.push(dumpLine(bytes, offset));
  }
  return lines.join('\n');
}

/** How the viewer shows `bytes`. */
export function view(bytes: Uint8Array): View {
  const shown = bytes.subarray(0, VIEW_LIMIT);
  const truncated = bytes.length > VIEW_LIMIT;
  try {
    // Cut at the limit, a character may be split: that is still text. A
    // decoder of its own, as a streaming one keeps what it has not decoded.
    const text = new TextDecoder('utf-8', { fatal: true }).decode(shown, {
      stream: truncated,
    });
    if (!BINARY_CONTROL.test(text)) {
      return { form: 'text', content: text, truncated };
    }
  } catch {
    // Not UTF-8: binary.
  }
  return { form: 'hex', content: hexdump(shown), truncated };
}
