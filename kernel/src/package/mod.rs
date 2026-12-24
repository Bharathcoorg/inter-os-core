// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Package Management & Execution Subsystem
//!
//! Handles verified loading, cryptographic verification, and revocation
//! of software packages before execution.

pub mod rapp;
pub mod revocation;
pub mod registry;
pub mod store;
pub mod dependency;
pub mod transaction;
/// The debug-control-plane-only fault seam for the install transaction.
/// Compiled out of every production image: without the feature the module --
/// and the halt point the journey pins -- does not exist in the binary.
#[cfg(feature = "debug-control-plane")]
pub mod fault;

use alloc::vec;
use alloc::vec::Vec;

pub use rapp::{
    build_rapp, build_rapp_v5_prefix, parse_rapp, RappArch, RappError, RappManifest,
    RAPP_FORMAT_VERSION, RAPP_FORMAT_VERSION_V5, RAPP_HEADER_SIZE, RAPP_MAGIC, RAPP_V5_HEADER_SIZE,
};
pub use registry::{PackageKind, PackageRegistry, PackageState, PACKAGE_REGISTRY};
pub use store::{PackageBlobStore, PACKAGE_BLOB_STORE};
pub use dependency::{Dependency, PackagePolicy, PackageVersion, Permission, VersionRequirement};
pub use transaction::{InstallStage, InstallTransaction};
pub use revocation::{
    KeyRotationProof, RevocationReason, RevocationRecord, RevocationRegistry, REVOCATION_REGISTRY,
};

/// Decides whether a registered package's publisher may still be launched.
///
/// WHY the question is asked again at launch: an installation record outlives
/// the moment it was written. The registry journal restores records across a
/// reboot, and a publisher key can be revoked at any time after the package
/// was verified. A launch therefore asks the device's publisher trust store
/// and its revocation list again, and a publisher that is no longer trusted
/// blocks the next launch rather than only the next install.
///
/// WHY the zero key is exempt: a zero-valued signer identity is how the
/// registry records an entry that has no publisher key at all -- the
/// first-party records the image seeds -- and not the identity of a publisher
/// whose key happens to be zero. The trust store only ever holds real
/// publisher keys, so a zero identity is not "an untrusted publisher", it is
/// "not a publisher at all".
pub fn publisher_may_launch(signer_identity: &[u8; 32]) -> bool {
    if *signer_identity == [0u8; 32] {
        return true;
    }
    REVOCATION_REGISTRY.lock().is_key_trusted(signer_identity)
}

/// The outcome of the kernel's publisher admission check for a registration.
///
/// WHY the check exists as one decision: a registration has to answer three
/// questions about the same signer -- does the caller's declaration match the
/// artifact, is the signer revoked, and does the device trust the signer --
/// and the answers have to agree with each other. Keeping them in one place
/// means the syscall cannot accidentally admit a signer that one of the
/// questions refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherAdmission {
    /// The declared signer is the artifact's signer, and the device trusts it.
    Admitted,
    /// The caller named a signer the artifact does not carry.
    SignerMismatch,
    /// The artifact's signer is on the device's revocation list.
    RevokedPublisher,
    /// The artifact's signer is a publisher the owner of the device never installed.
    UntrustedPublisher,
}

/// Decides whether a package registration may proceed.
///
/// WHY the declared signer is compared with the artifact's signer: the caller
/// is the party asking for the install, and a caller that may name its own
/// signer could claim the identity of any publisher the device trusts. The
/// artifact's own signing block is the only authority on which publisher
/// signed it.
///
/// WHY an untrusted signer is refused rather than admitted: the OS ships no
/// publisher root of its own, so a signer the owner of the device never
/// installed is a signer the device knows nothing about.
pub fn admit_publisher(declared_signer: &[u8; 32], artifact_signer: &[u8; 32]) -> PublisherAdmission {
    if declared_signer != artifact_signer {
        return PublisherAdmission::SignerMismatch;
    }
    let revocation = REVOCATION_REGISTRY.lock();
    if revocation.is_key_revoked(artifact_signer) {
        return PublisherAdmission::RevokedPublisher;
    }
    if !revocation.is_key_trusted(artifact_signer) {
        return PublisherAdmission::UntrustedPublisher;
    }
    PublisherAdmission::Admitted
}


/// First-party package registry metadata used by the userspace package service.
#[derive(Debug, Clone, Copy)]
pub struct PackageDescriptor {
    pub package_id: &'static str,
    pub path: &'static str,
    pub process_name: &'static str,
    pub display_name: &'static str,
    pub icon: &'static str,
    pub category: &'static str,
    pub is_system: bool,
}

pub const FIRST_PARTY_PACKAGES: &[PackageDescriptor] = &[
    PackageDescriptor { package_id: "org.interos.compositor", path: "/packages/org.interos.compositor.rapp", process_name: "compositor", display_name: "Compositor", icon: "COMP", category: "Tools", is_system: true },
    PackageDescriptor { package_id: "org.interos.launcher", path: "/packages/org.interos.launcher.rapp", process_name: "launcher", display_name: "Launcher", icon: "HOME", category: "Tools", is_system: true },
    PackageDescriptor { package_id: "org.interos.settings", path: "/packages/org.interos.settings.rapp", process_name: "app_settings", display_name: "Settings", icon: "SET", category: "Tools", is_system: false },
    PackageDescriptor { package_id: "org.interos.calculator", path: "/packages/org.interos.calculator.rapp", process_name: "app_calculator", display_name: "Calculator", icon: "CALC", category: "Tools", is_system: false },
    PackageDescriptor { package_id: "org.interos.dialer", path: "/packages/org.interos.dialer.rapp", process_name: "app_dialer", display_name: "Dialer", icon: "CALL", category: "Personal", is_system: false },
    PackageDescriptor { package_id: "org.interos.vault", path: "/packages/org.interos.vault.rapp", process_name: "app_vault", display_name: "Vault", icon: "VAULT", category: "Work", is_system: false },
    PackageDescriptor { package_id: "org.interos.camera", path: "/packages/org.interos.camera.rapp", process_name: "app_camera", display_name: "Camera", icon: "CAM", category: "Personal", is_system: false },
    PackageDescriptor { package_id: "org.interos.browser", path: "/packages/org.interos.browser.rapp", process_name: "app_browser", display_name: "Browser", icon: "WEB", category: "Personal", is_system: false },
    PackageDescriptor { package_id: "org.interos.messages", path: "/packages/org.interos.messages.rapp", process_name: "app_messages", display_name: "Messages", icon: "MSG", category: "Personal", is_system: false },
    PackageDescriptor { package_id: "org.interos.calendar", path: "/packages/org.interos.calendar.rapp", process_name: "app_calendar", display_name: "Calendar", icon: "CAL", category: "Work", is_system: false },
    PackageDescriptor { package_id: "org.interos.music", path: "/packages/org.interos.music.rapp", process_name: "app_music", display_name: "Music", icon: "MUS", category: "Personal", is_system: false },
    PackageDescriptor { package_id: "org.interos.file_manager", path: "/packages/org.interos.file_manager.rapp", process_name: "app_file_manager", display_name: "Files", icon: "FILE", category: "Work", is_system: false },
    PackageDescriptor { package_id: "org.interos.gallery", path: "/packages/org.interos.gallery.rapp", process_name: "app_gallery", display_name: "Gallery", icon: "PIC", category: "Personal", is_system: false },
    PackageDescriptor { package_id: "org.interos.notes", path: "/packages/org.interos.notes.rapp", process_name: "app_notes", display_name: "Notes", icon: "NOTE", category: "Personal", is_system: false },
    PackageDescriptor { package_id: "org.interos.agentmanager", path: "/packages/org.interos.agentmanager.rapp", process_name: "app_agent_manager", display_name: "Agent Manager", icon: "AI", category: "Tools", is_system: false },
    PackageDescriptor { package_id: "org.interos.agent_store", path: "/packages/org.interos.agent_store.rapp", process_name: "app_agent_store", display_name: "Agent Store", icon: "AST", category: "Tools", is_system: false },
    PackageDescriptor { package_id: "org.interos.video_player", path: "/packages/org.interos.video_player.rapp", process_name: "app_video_player", display_name: "Video Player", icon: "VID", category: "Personal", is_system: false },
];

pub fn first_party_package(package_id: &str) -> Option<&'static PackageDescriptor> {
    FIRST_PARTY_PACKAGES.iter().find(|pkg| pkg.package_id == package_id)
}

pub fn first_party_package_by_process_name(process_name: &str) -> Option<&'static PackageDescriptor> {
    FIRST_PARTY_PACKAGES.iter().find(|pkg| pkg.process_name == process_name)
}

/// What the first-party applications declare they can handle.
///
/// WHY this table and not a table inside one app: "who handles this file" is a
/// question about the device, and an answer that lives inside one of the
/// programs it is about is an answer that program can edit. Every entry here
/// is the same declaration the corresponding application's `manifest.json`
/// makes, and the content-intent contract test compares the two so they
/// cannot drift apart.
///
/// WHY the kinds are strings: the table is read by the contract test, and a
/// test that has to know the numeric encoding of a kind is a test that can be
/// broken by renumbering the ABI.
pub const FIRST_PARTY_INTENTS: &[(&str, &str, &str)] = &[
    // The video player opens the videos the device holds.
    ("org.interos.video_player", "mime", "video/avi"),
    ("org.interos.video_player", "mime", "video/x-msvideo"),
    ("org.interos.video_player", "mime", "video/x-motion-jpeg"),
    ("org.interos.video_player", "mime", "video/x-raw"),
    ("org.interos.video_player", "mime", "video/x-ppm"),
    // The gallery decodes the images the device holds. It lists videos but
    // has no video decoder, so it declares no video handler.
    ("org.interos.gallery", "mime", "image/png"),
    ("org.interos.gallery", "mime", "image/gif"),
    ("org.interos.gallery", "mime", "image/bmp"),
    ("org.interos.gallery", "mime", "image/jpeg"),
    ("org.interos.gallery", "mime", "image/webp"),
    ("org.interos.gallery", "mime", "image/qoi"),
    ("org.interos.gallery", "mime", "image/x-portable-pixmap"),
    // The music app opens the audio the device holds.
    ("org.interos.music", "mime", "audio/mpeg"),
    ("org.interos.music", "mime", "audio/wav"),
    ("org.interos.music", "mime", "audio/flac"),
    // The notes app opens the notes the device holds.
    ("org.interos.notes", "mime", "text/x-interos-note"),
    // The browser opens the web.
    ("org.interos.browser", "scheme", "http"),
    ("org.interos.browser", "scheme", "https"),
    // The settings app owns the wallpaper slot and the ringtone slot, so it is
    // the package that handles the actions that fill them.
    ("org.interos.settings", "action", "org.interos.action.set_wallpaper"),
    ("org.interos.settings", "action", "org.interos.action.set_lock_wallpaper"),
    ("org.interos.settings", "action", "org.interos.action.set_ringtone"),
];

/// The kind a declaration names.
fn intent_kind(name: &str) -> Option<crate::content::intent::IntentKind> {
    use crate::content::intent::IntentKind;
    match name {
        "mime" => Some(IntentKind::Mime),
        "scheme" => Some(IntentKind::Scheme),
        "action" => Some(IntentKind::Action),
        _ => None,
    }
}

/// Registers the first-party declarations with the device's intent registry.
pub fn seed_intent_registry() {
    use crate::content::intent::{IntentDeclaration, INTENT_REGISTRY};
    let mut grouped: Vec<(&'static str, Vec<IntentDeclaration>)> = Vec::new();
    for (package_id, kind, value) in FIRST_PARTY_INTENTS {
        let Some(kind) = intent_kind(kind) else { continue };
        match grouped.iter_mut().find(|(id, _)| id == package_id) {
            Some((_, declarations)) => {
                declarations.push(IntentDeclaration::new(kind, value));
            }
            None => {
                grouped.push((package_id, vec![IntentDeclaration::new(kind, value)]));
            }
        }
    }
    let mut registry = INTENT_REGISTRY.lock();
    let mut seeded = 0usize;
    let mut packages = 0usize;
    for (package_id, declarations) in grouped {
        seeded += declarations.len();
        packages += 1;
        registry.register(package_id, &declarations);
    }
    crate::serial_println!(
        "[CONTENT] Intent registry seeded with {} declared handler(s) from {} package(s).",
        seeded,
        packages
    );
    drop(registry);

    // Restore intents declared by verified third-party RAPP packages installed across reboots
    restore_persisted_rapp_intents();
}

/// Scans active packages in [`PACKAGE_REGISTRY`], reads their payloads from [`PACKAGE_BLOB_STORE`],
/// verifies integrity and signatures, and registers declared intents into [`INTENT_REGISTRY`].
pub fn restore_persisted_rapp_intents() {
    let active_entries = PACKAGE_REGISTRY.lock().active_entries();
    if active_entries.is_empty() {
        return;
    }

    let mut restored_handlers = 0usize;
    let mut restored_packages = 0usize;

    for entry in active_entries {
        if first_party_package(&entry.package_id).is_some() {
            continue;
        }

        let blob = {
            let store = PACKAGE_BLOB_STORE.lock();
            store.get(&entry.package_id).cloned()
        };

        let Some(blob) = blob else {
            crate::serial_println!(
                "[CONTENT] Missing blob for persisted package '{}'; skipping intent restoration.",
                entry.package_id
            );
            continue;
        };

        if blob.version != entry.version {
            crate::serial_println!(
                "[CONTENT] Version mismatch for persisted package '{}' (registry={:?}, store={:?}); skipping intent restoration.",
                entry.package_id,
                entry.version,
                blob.version
            );
            continue;
        }

        let Ok(blob_bytes) = blob.read_all_verified() else {
            crate::serial_println!(
                "[CONTENT] Persisted package '{}' payload failed verification during intent restoration; skipping.",
                entry.package_id
            );
            continue;
        };

        match parse_rapp(&blob_bytes) {
            Ok(manifest) => {
                if manifest.package_id == entry.package_id && manifest.version == entry.version {
                    if !manifest.intents.is_empty() {
                        let count = manifest.intents.len();
                        crate::content::INTENT_REGISTRY
                            .lock()
                            .register(&manifest.package_id, &manifest.intents);
                        restored_handlers += count;
                        restored_packages += 1;
                        crate::serial_println!(
                            "[CONTENT] Restored {} intent handler(s) from verified persisted package '{}'.",
                            count,
                            entry.package_id
                        );
                    }
                } else {
                    crate::serial_println!(
                        "[CONTENT] Persisted package '{}' manifest ID/version mismatch; skipping intent restoration.",
                        entry.package_id
                    );
                }
            }
            Err(err) => {
                crate::serial_println!(
                    "[CONTENT] Persisted package '{}' failed verification during intent restoration ({:?}); skipping.",
                    entry.package_id,
                    err
                );
            }
        }
    }

    if restored_packages > 0 {
        crate::serial_println!(
            "[CONTENT] Persisted RAPP intent restoration complete: {} handler(s) from {} package(s).",
            restored_handlers,
            restored_packages
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::intent::{IntentDeclaration, IntentKind, INTENT_REGISTRY};
    use crate::package::rapp::{
        build_rapp_v4, signed_message, RappArch, RAPP_FORMAT_VERSION_V4, RAPP_SIGNATURE_OFFSET,
        RAPP_SIGNATURE_SIZE, RAPP_V3_HEADER_SIZE,
    };
    use ed25519_dalek::Signer;

    /// A registration is admitted only for the signer the artifact carries and
    /// only while the device still trusts that signer.
    ///
    /// WHY each refusal is pinned separately: the three refusals describe
    /// three different faults -- a caller that named a publisher the artifact
    /// does not carry, a publisher the device has revoked, and a publisher the
    /// owner of the device never installed -- and a caller that is told the
    /// wrong fault is told the wrong thing about what to fix.
    ///
    /// Pinning assertions: a mismatch is refused even when the declared
    /// publisher is trusted, an untrusted publisher is refused even when the
    /// declaration matches, a revoked publisher is refused by name, and the
    /// matching, trusted, unrevoked case is admitted.
    #[test]
    fn a_registration_is_admitted_only_for_the_artifact_signer_the_device_trusts() {
        let artifact_signer = [0x61u8; 32];
        let other_signer = [0x62u8; 32];

        REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(artifact_signer, "com.example.trusted")
            .expect("the trust store has room");

        assert_eq!(
            admit_publisher(&artifact_signer, &artifact_signer),
            PublisherAdmission::Admitted,
            "the artifact's own trusted publisher must be admitted"
        );
        assert_eq!(
            admit_publisher(&other_signer, &artifact_signer),
            PublisherAdmission::SignerMismatch,
            "a declaration that names another publisher must be refused even when that publisher is trusted"
        );

        REVOCATION_REGISTRY
            .lock()
            .place_key_on_crl(&artifact_signer, RevocationReason::KeyCompromised, 30, "package-test")
            .expect("the CRL has room");
        assert_eq!(
            admit_publisher(&artifact_signer, &artifact_signer),
            PublisherAdmission::RevokedPublisher,
            "a revoked publisher must be refused by name"
        );
        REVOCATION_REGISTRY.lock().revoked_keys.remove(&artifact_signer);

        let unknown = [0x63u8; 32];
        assert_eq!(
            admit_publisher(&unknown, &unknown),
            PublisherAdmission::UntrustedPublisher,
            "a publisher the owner never installed must be refused as untrusted"
        );

        REVOCATION_REGISTRY.lock().trusted_keys.remove(&artifact_signer);
    }

    /// A revocation that arrives after the installation blocks the next launch.
    ///
    /// WHY this is the property the acceptance contract asks for: the registry
    /// record outlives the moment it was written, so a publisher that is
    /// revoked afterwards must not be launchable on the strength of the
    /// verification that happened before the revocation.
    ///
    /// Pinning assertions: the package is launchable while its publisher is
    /// trusted, and it stops being launchable the moment the publisher is
    /// revoked -- with no reinstall in between.
    #[test]
    fn a_revocation_after_installation_blocks_the_next_launch() {
        let signer = [0x64u8; 32];
        let package_id = "org.interos.launch_after_revocation_test";

        REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(signer, "com.example.launchable")
            .expect("the trust store has room");

        let mut registry = PackageRegistry::new();
        registry.insert_active_with_signer_for_test(package_id, (1, 0, 0), signer);
        assert!(
            registry.launch_allowed(package_id, (1, 0, 0)),
            "a package whose publisher is trusted must be launchable"
        );

        REVOCATION_REGISTRY
            .lock()
            .place_key_on_crl(&signer, RevocationReason::MaliciousBehavior, 31, "package-test")
            .expect("the CRL has room");
        assert!(
            !registry.launch_allowed(package_id, (1, 0, 0)),
            "a publisher revoked after the installation must block the next launch"
        );
        assert!(
            !publisher_may_launch(&signer),
            "the launch gate must report the revoked publisher as unlaunchable"
        );

        REVOCATION_REGISTRY.lock().revoked_keys.remove(&signer);
        REVOCATION_REGISTRY.lock().trusted_keys.remove(&signer);
    }

    /// The first-party records the image seeds carry no publisher, and they
    /// must not be mistaken for an untrusted publisher.
    ///
    /// WHY this exemption exists: a zero-valued signer identity is how the
    /// registry records an entry that has no publisher key at all. The trust
    /// store only holds real publisher keys, so asking it about a zero
    /// identity would answer "untrusted" about a package that was never
    /// signed by anybody.
    #[test]
    fn a_first_party_record_is_not_treated_as_an_untrusted_publisher() {
        assert!(
            publisher_may_launch(&[0u8; 32]),
            "a record with no publisher key must not be refused as an untrusted publisher"
        );
    }

    #[test]
    fn seed_intent_registry_populates_first_party_intents() {
        seed_intent_registry();
        let registry = INTENT_REGISTRY.lock();
        let handler = registry.resolve(IntentKind::Mime, "image/png");
        assert_eq!(handler, Some("org.interos.gallery"));
        let browser = registry.resolve(IntentKind::Scheme, "https");
        assert_eq!(browser, Some("org.interos.browser"));
    }

    #[test]
    fn persisted_rapp_intents_restored_across_reboot() {
        let pkg_id = "org.interos.custom_app";
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[55; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();

        let payload = &[0x7F, b'E', b'L', b'F', 0, 0, 0, 0];
        let declarations = [IntentDeclaration::new(
            IntentKind::Mime,
            "application/x-custom-doc",
        )];

        let mut pkg = build_rapp_v4(
            pkg_id,
            &pub_key,
            (1, 0, 0),
            RappArch::X86_64,
            &[1],
            &[],
            &declarations,
            payload,
            &[0u8; 64],
        );

        REVOCATION_REGISTRY
            .lock()
            .grant_trust_root(pub_key, "custom_app_key")
            .unwrap();

        let section_len = u32::from_le_bytes([pkg[0xB4], pkg[0xB5], pkg[0xB6], pkg[0xB7]]) as usize;
        let section_start = RAPP_V3_HEADER_SIZE + 1 * 2;
        let payload_offset = section_start + section_len;
        let msg = signed_message(&pkg, payload_offset, payload.len());
        let sig = signing_key.sign(&msg);
        pkg[RAPP_SIGNATURE_OFFSET..RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE]
            .copy_from_slice(&sig.to_bytes());

        // Stage in blob store and active package registry
        let verified = parse_rapp(&pkg).expect("test package must parse and verify");
        assert_eq!(verified.format_version, RAPP_FORMAT_VERSION_V4);

        {
            let mut store = PACKAGE_BLOB_STORE.lock();
            store.insert_for_test(pkg_id, (1, 0, 0), &pkg);
        }
        {
            let mut reg = PACKAGE_REGISTRY.lock();
            reg.insert_active_for_test(pkg_id, (1, 0, 0));
        }

        // Before intent restoration: unregister to simulate reboot wipe
        INTENT_REGISTRY.lock().unregister(pkg_id);
        assert_eq!(
            INTENT_REGISTRY
                .lock()
                .resolve(IntentKind::Mime, "application/x-custom-doc"),
            None
        );

        // Run restoration (as happens during boot seed_intent_registry)
        seed_intent_registry();

        // Intent must now be resolved to the restored custom app
        assert_eq!(
            INTENT_REGISTRY
                .lock()
                .resolve(IntentKind::Mime, "application/x-custom-doc"),
            Some(pkg_id)
        );

        // Cleanup: remove and unregister
        INTENT_REGISTRY.lock().unregister(pkg_id);
        PACKAGE_BLOB_STORE.lock().remove_for_test(pkg_id);
        PACKAGE_REGISTRY.lock().remove_for_test(pkg_id);
    }
}
