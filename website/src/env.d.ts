// The modules Vite provides at build time (vite.config.js).

/**
 * The WASI builds of baldssl, one per release line (src/lines.json), as the
 * site serves them (baldsslWasm).
 */
declare module 'virtual:baldssl-wasm' {
  export interface Line {
    /** The Cargo feature it is built with, such as openssl-3-5. */
    feature: string;
    /** Its name on the page, such as OpenSSL 3.5. */
    label: string;
    /** Whether the page starts with it. */
    default: boolean;
    /** Its URL, relative to the page. */
    url: string;
    /** The SHA-256 of its bytes, in lowercase hexadecimal. */
    sha256: string;
  }
  export const lines: readonly Line[];
}

/** A Worker script, built, as its URL (Vite, "Import with Query Suffixes"). */
declare module '*?worker&url' {
  const url: string;
  export default url;
}

// The part of Trusted Types the page uses (W3C Trusted Types,
// https://w3c.github.io/trusted-types/dist/spec/), which TypeScript's DOM
// library does not declare: browsers without it leave `trustedTypes`
// undefined.

/** A script URL a policy has approved. */
interface TrustedScriptURL {
  readonly brand: unique symbol;
}

/** A named policy, with the conversions it allows. */
interface TrustedTypePolicy {
  createScriptURL(input: string): TrustedScriptURL;
}

/** The factory of policies. */
interface TrustedTypePolicyFactory {
  createPolicy(
    name: string,
    rules: { createScriptURL?: (input: string) => string },
  ): TrustedTypePolicy;
}

declare var trustedTypes: TrustedTypePolicyFactory | undefined;
