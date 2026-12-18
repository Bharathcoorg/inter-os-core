// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

/**
 * Minimal ambient declarations for the Node built-in modules this SDK uses.
 *
 * WHY these exist: `npm run build` must pass on a machine that has only the
 * one dependency this package declares -- the TypeScript compiler. Without
 * these declarations, `tsc` would have no types for `node:crypto`,
 * `node:test` and `node:assert/strict`, and the SDK would need a large
 * ambient type package whose Node version could drift away from the runtime
 * the tests actually execute on.
 *
 * These declarations type ONLY the surface the SDK actually calls -- the
 * crypto calls in src/crypto.ts, the test harness calls in src/test.ts, and
 * the Buffer global -- so they are build configuration, not a fabricated API.
 * The runtime behaviour they describe is executed by `npm test`
 * (node --test dist/test.js) and by tests/test_permission_mapping_contract.py,
 * which cross-checks the same table against the kernel source; a mismatch
 * between these declarations and Node would surface as a failing test, not as
 * a silent lie.
 *
 * If the SDK ever calls a Node API that is not declared below, tsc fails and
 * the missing surface must be added here deliberately. If `@types/node` is
 * ever installed for real, these declarations must be removed in the same
 * change so the two do not collide.
 */

declare module "node:crypto" {
  export interface Hash {
    update(data: Uint8Array): Hash;
    digest(): Uint8Array;
  }

  export interface KeyObject {
    readonly type: string;
  }

  export interface PrivateKeyInput {
    key: Uint8Array;
    format: "der" | "pem";
    type?: "pkcs8" | "spki";
  }

  export function createHash(algorithm: string): Hash;

  export function createPrivateKey(key: PrivateKeyInput): KeyObject;

  export function sign(
    algorithm: string | null,
    data: Uint8Array,
    key: KeyObject,
  ): Uint8Array;
}

declare module "node:test" {
  export default function test(name: string, fn: () => void | Promise<void>): void;
}

declare module "node:assert/strict" {
  const assert: {
    deepEqual(actual: unknown, expected: unknown, message?: string): void;
    equal(actual: unknown, expected: unknown, message?: string): void;
    notEqual(actual: unknown, expected: unknown, message?: string): void;
    ok(value: unknown, message?: string): void;
    throws(
      block: () => unknown,
      expected?: RegExp | ((err: unknown) => boolean),
      message?: string,
    ): void;
  };
  export default assert;
}

// The Buffer global as used by src/crypto.ts and the examples: the static
// `from` factory only. Node's real Buffer is a richer constructor; widening
// this declaration is a deliberate change, as is removing it if @types/node
// is ever installed.
declare var Buffer: {
  from(data: Uint8Array): Uint8Array;
  from(data: string, encoding?: string): Uint8Array;
};