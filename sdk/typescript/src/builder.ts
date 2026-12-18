// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

/**
 * Fluent builder for canonical RAPP v2 packages.
 */
import { CapabilityType, RappArch, type ResourceLimits } from "./types.ts";
import { sha256, signRappV2 } from "./crypto.ts";

export const ArchWasm = 3;
export const ArchWeb = 3;

/**
 * The RAPP manifest capability ladder: ids 1..=32 plus 40, 41 and 42.
 *
 * Pinned to kernel/src/capability/mod.rs (CapabilityType::to_raw / from_raw),
 * kernel/src/task/user.rs (capabilities_from_rapp_with_trust),
 * kernel/src/package/rapp.rs (parse_rapp) and docs/RAPP_FORMAT.md section 3.
 * The kernel's manifest parser accepts exactly this set: the literal range
 * 1..=32 plus the extension ids 40, 41 and 42.
 *
 * ids 1..=30 are the original ladder. ids 31, 32, 40, 41 and 42 are the
 * extension that names the kernel's OWN capability types, so a manifest can ask
 * for authority the device already knows how to check instead of authority the
 * device only mints. 41 package.install is device-wide state, so the kernel
 * gates it behind a platform publisher (kernel/src/package/rapp.rs,
 * requires_platform_publisher).
 *
 * WHY the ladder has holes: the kernel knows further ids, but no signed
 * manifest may declare them, so they are not named here:
 *   33 agent.task     the agent tool broker, consent-gated per tool at runtime
 *   34 voice.service  the voice assistant and speech service
 *   35 audio.capture  live microphone capture: the microphone itself
 *   36 webview.bridge native callbacks into an untrusted script context
 *   37 webview.service the system webview rendering service, which has no
 *                     enforcement site at all
 *   38 crypto.entropy bytes from the hardware TRNG, minted by the kernel per
 *                     audited built-in app
 *   39 tls.trust.read the operator-installed TLS trust anchors, minted by the
 *                     kernel per audited built-in app
 *   43 ota.management operating-system update management: it has no guest
 *                     consumer, so the update authority must not be obtainable
 *
 * `./types.ts` still enumerates only 1..18, so the extended identifiers are
 * carried here and narrowed to `CapabilityType` at the mapper boundary.
 *
 * This is the MANIFEST id space. It is not the consent id space below: here 4 is
 * HardwarePortIo, 7 is ProcessSpawn and 8 is ProcessKill.
 */
export const ManifestCapability = {
  SerialOutput: 1,
  FrameBufferDirect: 2,
  TimerTickRead: 3,
  HardwarePortIo: 4,
  IpcSend: 5,
  IpcReceive: 6,
  ProcessSpawn: 7,
  ProcessKill: 8,
  FileSystemRead: 9,
  FileSystemWrite: 10,
  StorageRawBlock: 11,
  NetworkSocket: 12,
  NetworkSend: 13,
  NetworkReceive: 14,
  ShmProducer: 15,
  ShmConsumer: 16,
  EventPoll: 17,
  SystemControl: 18,
  // Domain-scoped SystemControl: INVOKE bound to one service object, so holding
  // one confers no authority over any other domain (user.rs:762-766).
  SystemControlPower: 19, // SERVICE_POWER_CONTROL_OBJECT: power governor, battery telemetry
  SystemControlTelephony: 20, // SERVICE_TELEPHONY_CONTROL_OBJECT: modem, SMS, dialer
  SystemControlAudio: 21, // SERVICE_AUDIO_CONTROL_OBJECT: audio control; the microphone grant
  SystemControlCamera: 22, // SERVICE_CAMERA_CONTROL_OBJECT: camera frame capture
  SystemControlSensor: 23, // SERVICE_SENSOR_CONTROL_OBJECT: IMU, accelerometer, biometrics
  RealtimeClockRead: 24, // rtc.read
  ContentIndexRead: 25, // content.index_read
  ContentIntentDispatch: 26, // content.intent_dispatch
  SurfaceCapture: 27, // surface.capture
  AudioStream: 28, // audio.stream: AC'97 PCM output
  MemoryHeap: 29, // memory.heap
  ProcessThreads: 30, // process.threads
  // 31, 32 and 40..=42: the extension that names the kernel's own capability types.
  InferenceService: 31, // ai.inference: the on-device inference service
  SearchService: 32, // search.service: the system semantic search service
  AiResourceDiscovery: 40, // ai.resource_discovery: the AI model resource namespace
  PackageInstall: 41, // package.install: the device-wide package registry
  SurfaceCreate: 42, // surface.create: application-owned compositor surfaces
} as const;

export type ManifestCapabilityId = (typeof ManifestCapability)[keyof typeof ManifestCapability];

export const MANIFEST_CAPABILITY_MIN = 1;
export const MANIFEST_CAPABILITY_MAX = 42;

/** The manifest ids the kernel declares after the contiguous ladder. */
export const MANIFEST_CAPABILITY_EXTENSION_IDS = [40, 41, 42] as const;

/**
 * True when id is inside the RAPP manifest ladder the kernel will accept.
 *
 * WHY this is not a range check: the declarable ladder is 1..=32 plus the
 * extension ids 40, 41 and 42, so ids 33..=39 and 43 sit inside the bounds
 * and are still refused by the kernel's parser.
 */
export function isManifestCapability(id: number): boolean {
  if (!Number.isInteger(id)) return false;
  if (id >= MANIFEST_CAPABILITY_MIN && id <= 32) return true;
  return (MANIFEST_CAPABILITY_EXTENSION_IDS as readonly number[]).includes(id);
}

/**
 * The kernel's CONSENT-BROKER permission id space
 * (kernel/src/capability/permission.rs:37-85, SensitivePermission::from_u32).
 *
 * These are the values a user consent prompt grants at runtime; the broker mints
 * a scoped capability from them (permission.rs:189-293). They are never written
 * into a .rapp header. CameraCapture(4), Microphone(7) and Location(8) here are
 * the same numbers as HardwarePortIo(4), ProcessSpawn(7) and ProcessKill(8) in
 * the manifest space, which is why the two are kept distinct.
 *
 * Minted objects: Camera 0xCA00, Microphone 0xCA01, Location 0xCA02,
 * Sensors 0x5E45, Notifications IpcSend @ 0x9071.
 */
export const SensitivePermission = {
  TelephonyModem: 1,
  StorageSectorCrypt: 2,
  NetworkSend: 3,
  CameraCapture: 4,
  AudioSynthesis: 5,
  RtcClock: 6,
  Microphone: 7,
  Location: 8,
  Contacts: 9,
  Files: 10,
  Sms: 11,
  Sensors: 12,
  Bluetooth: 13,
  Notifications: 14,
  AgentTask: 15,
  AgentToolCalculator: 16,
  AgentToolClock: 17,
  AgentToolStorage: 18,
  AgentToolSettings: 19,
  AgentToolCapCheck: 20,
} as const;

export type SensitivePermissionId = (typeof SensitivePermission)[keyof typeof SensitivePermission];

/** One web permission resolved into both kernel id spaces. */
export interface WebPermissionGrant {
  /** RAPP v2 manifest ids for the package header. May be empty. */
  capabilities: CapabilityType[];
  /** Consent-broker ids the user must approve at runtime. May be empty. */
  consent: SensitivePermissionId[];
}

interface RawWebPermissionGrant {
  manifest: readonly number[];
  consent: readonly number[];
}

/**
 * The single authoritative web-permission table, mirrored by
 * sdk/go/rapp/builder.go and tools/port_web.py.
 * tests/test_permission_mapping_contract.py pins all three against each other
 * and against the kernel.
 *
 * WHY camera is not 4, microphone not 7 and geolocation not 8: those are the
 * CONSENT ids. In the kernel raw type space the same numbers are HardwarePortIo,
 * ProcessSpawn and ProcessKill (kernel/src/capability/mod.rs,
 * CapabilityType::to_raw), and the manifest minter used to pass them straight
 * through, so emitting them for a camera/mic/location prompt handed a web app
 * raw x86 port I/O and process control. The minter now refuses 4/7/8 without
 * system platform trust and reshapes them through sensitive_manifest_shape, but
 * the scoped service grants above remain the correct declaration.
 *
 * geolocation and notifications have NO manifest identifier: the ladder defines
 * no GNSS object, and NotificationPost (syscall 110) authorizes on the caller's
 * own package identity. kernel/src/package/dependency.rs
 * (from_rapp_capabilities) derives neither Permission::Location nor
 * Permission::Notifications from any manifest id. Their only honest grant is a
 * consent request, so their manifest list is empty.
 */
const WEB_PERMISSION_GRANTS: Readonly<Record<string, RawWebPermissionGrant>> = {
  camera: { manifest: [ManifestCapability.SystemControlCamera], consent: [SensitivePermission.CameraCapture] },
  cameracapture: { manifest: [ManifestCapability.SystemControlCamera], consent: [SensitivePermission.CameraCapture] },

  microphone: { manifest: [ManifestCapability.SystemControlAudio], consent: [SensitivePermission.Microphone] },
  mic: { manifest: [ManifestCapability.SystemControlAudio], consent: [SensitivePermission.Microphone] },

  sensor: { manifest: [ManifestCapability.SystemControlSensor], consent: [SensitivePermission.Sensors] },
  sensors: { manifest: [ManifestCapability.SystemControlSensor], consent: [SensitivePermission.Sensors] },
  accelerometer: { manifest: [ManifestCapability.SystemControlSensor], consent: [SensitivePermission.Sensors] },
  gyroscope: { manifest: [ManifestCapability.SystemControlSensor], consent: [SensitivePermission.Sensors] },

  geolocation: { manifest: [], consent: [SensitivePermission.Location] },
  location: { manifest: [], consent: [SensitivePermission.Location] },

  notifications: { manifest: [], consent: [SensitivePermission.Notifications] },
  notification: { manifest: [], consent: [SensitivePermission.Notifications] },

  storage: { manifest: [ManifestCapability.FileSystemRead, ManifestCapability.FileSystemWrite], consent: [SensitivePermission.Files] },
  "persistent-storage": { manifest: [ManifestCapability.FileSystemRead, ManifestCapability.FileSystemWrite], consent: [SensitivePermission.Files] },
  files: { manifest: [ManifestCapability.FileSystemRead, ManifestCapability.FileSystemWrite], consent: [SensitivePermission.Files] },
  filesystemread: { manifest: [ManifestCapability.FileSystemRead], consent: [] },
  "vfs.read": { manifest: [ManifestCapability.FileSystemRead], consent: [] },
  filesystemwrite: { manifest: [ManifestCapability.FileSystemWrite], consent: [] },
  "vfs.write": { manifest: [ManifestCapability.FileSystemWrite], consent: [] },

  // Network is granted only when asked for by name, never as a fallback.
  network: {
    manifest: [ManifestCapability.NetworkSocket, ManifestCapability.NetworkSend, ManifestCapability.NetworkReceive],
    consent: [SensitivePermission.NetworkSend],
  },
  networksocket: { manifest: [ManifestCapability.NetworkSocket], consent: [] },
  networksend: { manifest: [ManifestCapability.NetworkSend], consent: [] },
  networkreceive: { manifest: [ManifestCapability.NetworkReceive], consent: [] },

  audio: { manifest: [ManifestCapability.AudioStream], consent: [SensitivePermission.AudioSynthesis] },
  "audio.feedback": { manifest: [ManifestCapability.AudioStream], consent: [SensitivePermission.AudioSynthesis] },
  audiosynthesis: { manifest: [ManifestCapability.AudioStream], consent: [SensitivePermission.AudioSynthesis] },

  telephony: { manifest: [ManifestCapability.SystemControlTelephony], consent: [SensitivePermission.TelephonyModem] },
  telephonymodem: { manifest: [ManifestCapability.SystemControlTelephony], consent: [SensitivePermission.TelephonyModem] },
  phone: { manifest: [ManifestCapability.SystemControlTelephony], consent: [SensitivePermission.TelephonyModem] },
  sms: { manifest: [ManifestCapability.SystemControlTelephony], consent: [SensitivePermission.TelephonyModem] },

  telemetry: { manifest: [ManifestCapability.SystemControlPower], consent: [] },
  "telemetry.battery": { manifest: [ManifestCapability.SystemControlPower], consent: [] },
};

/**
 * Resolves a web permission identifier into both kernel id spaces.
 *
 * Throws for an unrecognized identifier. There is no default grant: an unknown
 * permission string must fail closed, never fall through to ambient network
 * access.
 */
export function resolveWebPermission(perm: string): WebPermissionGrant {
  const grant = WEB_PERMISSION_GRANTS[perm.toLowerCase().trim()];
  if (!grant) {
    throw new Error(
      `RAPP: unknown web permission ${JSON.stringify(perm)}; no capability is granted for an unrecognized permission`,
    );
  }
  // Copies, so a caller cannot mutate the shared table.
  return {
    capabilities: [...grant.manifest] as CapabilityType[],
    consent: [...grant.consent] as SensitivePermissionId[],
  };
}

/**
 * Maps a web permission identifier to the canonical RAPP v2 manifest capability
 * ids a package header may declare. Throws for an unrecognized identifier.
 *
 * A recognized permission the manifest ABI cannot express (geolocation,
 * notifications) yields an empty array; use mapWebPermissionToConsent for the
 * consent request that does express it.
 */
export function mapWebPermissionToCapabilities(perm: string): CapabilityType[] {
  return resolveWebPermission(perm).capabilities;
}

/**
 * Maps a web permission identifier to the consent-broker permissions the user
 * must approve at runtime. These are never written into a manifest header.
 */
export function mapWebPermissionToConsent(perm: string): SensitivePermissionId[] {
  return resolveWebPermission(perm).consent;
}

export class RappBuilder {
  private packageId = "";
  private publisherKey: Uint8Array | null = null;
  private version: [number, number, number] = [1, 0, 0];
  private arch: RappArch = RappArch.X86_64;
  private capabilities: CapabilityType[] = [];
  private limits: ResourceLimits = { maxCpuTicks: 20000n, maxMemoryBytes: 65536n };
  private payload: Uint8Array = new Uint8Array(0);

  public static create(packageId: string): RappBuilder {
    const b = new RappBuilder();
    b.packageId = packageId;
    return b;
  }

  public setPublisherKey(publicKey: Uint8Array): this {
    if (publicKey.length !== 32) throw new Error("RAPP: publisher key must be 32 bytes");
    this.publisherKey = new Uint8Array(publicKey);
    return this;
  }

  public setArch(arch: RappArch): this { this.arch = arch; return this; }

  public setVersion(major: number, minor: number, patch: number): this {
    // Fail closed on a width the ABI does not have: the kernel reads the
    // version as three u16 fields at 0x48/0x4A/0x4C (kernel/src/package/
    // rapp.rs, parse_rapp), and DataView.setUint16 wraps anything above
    // 65535 modulo 65536. A wrapped version is a different version than the
    // one declared, and update ordering is decided by it, so the builder
    // refuses instead of silently renaming the package's version.
    for (const part of [major, minor, patch]) {
      if (!Number.isInteger(part) || part < 0 || part > 65535) {
        throw new Error(
          "RAPP: version components must be integers in 0..=65535 (the kernel's u16 version fields)",
        );
      }
    }
    this.version = [major, minor, patch];
    return this;
  }

  public addCapability(cap: CapabilityType): this {
    if (!this.capabilities.includes(cap)) this.capabilities.push(cap);
    return this;
  }

  public setLimits(maxCpuTicks: bigint, maxMemoryBytes: bigint): this {
    this.limits = { maxCpuTicks, maxMemoryBytes };
    return this;
  }

  public setPayload(elfPayload: Uint8Array): this {
    this.payload = new Uint8Array(elfPayload);
    return this;
  }

  /**
   * Builds the unsigned RAPP v2 binary. The kernel will reject it until
   * a valid Ed25519 signature is inserted and the publisher is trusted.
   */
  public buildBinary(): Uint8Array {
    if (!this.packageId) throw new Error("RAPP: package ID cannot be empty");
    if (!this.publisherKey) throw new Error("RAPP: publisher public key is required");
    if (this.capabilities.length > 1024) throw new Error("RAPP: too many capabilities");
    // Fail closed on identifiers the manifest ABI does not define. The kernel's
    // manifest parser accepts exactly ids 1..=32 plus the extension ids 40, 41
    // and 42 (parse_rapp's
    // `!(1..=32).contains(&cap) && !RAPP_EXTENSION_CAPABILITY_IDS.contains(&cap)`
    // check in kernel/src/package/rapp.rs); the ids it skips are authority a
    // manifest must never be a second route to.
    for (const cap of this.capabilities) {
      if (!isManifestCapability(cap)) {
        throw new Error(`RAPP: capability ${cap} is outside the RAPP manifest ladder (1..=32 plus 40, 41 and 42)`);
      }
    }

    const enc = new TextEncoder();
    const pkgBytes = enc.encode(this.packageId);
    // Fail closed on an identifier the kernel's parser would refuse or
    // reinterpret. kernel/src/package/rapp.rs, is_valid_package_id, admits a
    // package id only as 1..=32 UTF-8 bytes with no NUL, no '/', no '\' and
    // no "..". The old code silently truncated anything longer into the
    // 32-byte field, and the package registry is keyed by this field: two
    // long ids sharing a prefix would have produced one identity, a silent
    // rename the developer never declared.
    if (
      pkgBytes.length === 0 ||
      pkgBytes.length > 32 ||
      pkgBytes.includes(0x00) ||
      pkgBytes.includes(0x2f) ||
      pkgBytes.includes(0x5c) ||
      this.packageId.includes("..")
    ) {
      throw new Error(
        "RAPP: package ID must be 1..=32 UTF-8 bytes with no NUL, '/', '\\' or \"..\" (the kernel's is_valid_package_id)",
      );
    }
    const digest = sha256(this.payload);
    const headerSize = 0xB4;
    const out = new Uint8Array(headerSize + this.capabilities.length * 2 + this.payload.length);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);

    out.set([0x52, 0x41, 0x50, 0x50], 0x00);
    view.setUint16(0x04, 2, true);
    view.setUint16(0x06, this.arch, true);

    out.set(pkgBytes, 0x08);
    out.set(this.publisherKey, 0x28);

    view.setUint16(0x48, this.version[0], true);
    view.setUint16(0x4A, this.version[1], true);
    view.setUint16(0x4C, this.version[2], true);
    view.setUint16(0x4E, this.capabilities.length, true);
    out.set(digest, 0x50);

    // Signature field 0x70..0xAF remains zero until signing.
    view.setUint32(0xB0, this.payload.length, true);

    let offset = 0xB4;
    for (const cap of this.capabilities) {
      view.setUint16(offset, cap, true);
      offset += 2;
    }
    out.set(this.payload, offset);
    return out;
  }

  public buildSigned(privateKey: Uint8Array): Uint8Array {
    return signRappV2(this.buildBinary(), privateKey);
  }
}
