// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

/**
 * Example: Assembling and signing a verified Blinkit 10-Minute Groceries Package (.rapp).
 *
 * Run with `node examples/blinkit_reorder.ts` (Node >= 23.6 executes .ts
 * directly). The example derives an Ed25519 key pair from the development
 * seed below, embeds the PUBLIC half as the publisher key and signs the
 * package with the private half, so the container it prints is one the device
 * can verify once the device owner installs that publisher as trusted. The
 * kernel still decides trust at install time (kernel/src/package/rapp.rs,
 * parse_rapp); nothing here makes the package trusted by itself.
 */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { RappBuilder, RappArch, CapabilityType } from "../src/index.ts";

// Development seed for the example only. Any 32 bytes are a valid Ed25519
// seed; this one is not a secret and must not be used to sign anything real.
const SOVEREIGN_DEV_SEED = new TextEncoder().encode("INTER_OS_SOVEREIGN_DEV_KEY_2026!");
if (SOVEREIGN_DEV_SEED.length !== 32) {
  throw new Error("example: the development seed must be 32 bytes");
}

// The canonical PKCS#8 wrapper for a 32-byte Ed25519 seed (RFC 8410), the
// same shape src/crypto.ts accepts.
const PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
  0x04, 0x22, 0x04, 0x20,
]);
const der = new Uint8Array(PKCS8_PREFIX.length + SOVEREIGN_DEV_SEED.length);
der.set(PKCS8_PREFIX, 0);
der.set(SOVEREIGN_DEV_SEED, PKCS8_PREFIX.length);
const privateKey = createPrivateKey({ key: Buffer.from(der), format: "der", type: "pkcs8" });

// The publisher key the package must carry is the seed's own public key.
const jwk = createPublicKey(privateKey).export({ format: "jwk" }) as { x?: string };
if (!jwk.x) throw new Error("example: could not derive the Ed25519 public key");
const publisherKey = new Uint8Array(Buffer.from(jwk.x, "base64url"));

// Minimal valid ELF/binary payload
const elfPayload = new Uint8Array([
  0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x02, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x78, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

// buildSigned returns the complete package: the header, the capability
// table, the payload, and the Ed25519 signature spliced into the header's
// 0x70..0xB0 field. The unsigned form keeps that field zero until signing.
const rappBinary = RappBuilder.create("blinkit.cart_checkout")
  .setPublisherKey(publisherKey)
  .setArch(RappArch.X86_64)
  .setVersion(1, 2, 0)
  .addCapability(CapabilityType.SerialOutput)
  .addCapability(CapabilityType.IpcSend)
  .setLimits(15000n, 65536n)
  .setPayload(elfPayload)
  .buildSigned(SOVEREIGN_DEV_SEED);

const signature = rappBinary.subarray(0x70, 0xb0);
console.log("Assembled .rapp Binary size:", rappBinary.length, "bytes");
console.log("Developer Signature (hex):", Buffer.from(signature).toString("hex"));