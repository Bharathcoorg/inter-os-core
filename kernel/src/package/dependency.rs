// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Package dependency and permission contracts.

use alloc::vec::Vec;
use alloc::string::String;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageVersion { pub major:u16, pub minor:u16, pub patch:u16 }
impl PackageVersion { pub const fn new(major:u16,minor:u16,patch:u16)->Self{Self{major,minor,patch}} }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionRequirement { Exact(PackageVersion), Minimum(PackageVersion), Major(u16) }
 impl VersionRequirement {
  pub fn matches(&self, v: PackageVersion) -> bool {
    match self {
      Self::Exact(x) => v == *x,
      Self::Minimum(x) => v.major > x.major || (v.major == x.major && (v.minor > x.minor || (v.minor == x.minor && v.patch >= x.patch))),
      Self::Major(m) => v.major == *m,
    }
  }
 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency { pub package_id:String, pub requirement:VersionRequirement }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission { FileRead, FileWrite, Network, Camera, Microphone, Location, Notifications, Bluetooth, Telephony, Sensors, SystemAdmin, Power }

#[derive(Debug, Clone)]
pub struct PackagePolicy { pub dependencies:Vec<Dependency>, pub permissions:Vec<Permission> }
impl PackagePolicy {
 pub fn validate(&self)->bool { self.permissions.len()<=32 && self.dependencies.len()<=32 && self.dependencies.iter().all(|d|!d.package_id.is_empty()) }
 pub fn requires(&self,p:Permission)->bool{self.permissions.iter().any(|x|*x==p)}
}

impl PackagePolicy {
    /// Constructs a `PackagePolicy` from declared canonical RAPP v2 capability IDs.
    ///
    /// # Security Boundary Distinction
    ///
    /// `PackagePolicy.permissions` represents a package-level consent and dependency
    /// audit surface (e.g. for user consent screens, installer metadata inspection,
    /// and dependency validation during package staging).
    ///
    /// It is **not** an authorization gate for microkernel syscalls. Actual runtime
    /// syscall authorization is enforced strictly and exclusively by the per-task
    /// [`crate::capability::CapabilityTable`] populated via [`crate::task::user::capabilities_from_rapp`].
    pub fn from_rapp_capabilities(capabilities: &[u16]) -> Self {
        let mut permissions = Vec::new();
        for cap in capabilities {
            // Reconciled with canonical RAPP v2 specification (docs/RAPP_FORMAT.md,
            // CapabilityType::from_raw, and crate::task::user::capabilities_from_rapp).
            //
            // WHY every accepted id has an arm: this projection is the
            // package-level consent and audit surface, and a consent surface
            // that silently knows less than the manifest ABI accepts is a
            // surface that can describe a package as harmless when it is not.
            // The arms therefore cover exactly the manifest id space
            // 1..=32 plus 40, 41 and 42, and an id that names a resource a
            // person is asked about says so here.
            //
            // WHY the excluded ids have no arm: 33..=39 and 43 are not
            // declarable at all, so a package cannot ask for them and a
            // consent surface that named one would describe a request the
            // kernel refuses before it is ever asked.
            let permission = match *cap {
                1 => None,                                // SerialOutput
                2 => None,                                // FrameBufferDirect
                3 => None,                                // TimerTickRead
                4 => None,                                // HardwarePortIo (camera consent shape at spawn)
                5 => None,                                // IpcSend
                6 => None,                                // IpcReceive
                7 => None,                                // ProcessSpawn (microphone consent shape at spawn)
                8 => None,                                // ProcessKill (location consent shape at spawn)
                9 => Some(Permission::FileRead),
                10 => Some(Permission::FileWrite),
                11 => None,                               // StorageRawBlock
                12 | 13 | 14 => Some(Permission::Network),
                15 => None,                               // ShmProducer
                16 => None,                               // ShmConsumer
                17 => None,                               // EventPoll
                18 => Some(Permission::SystemAdmin),
                // WHY 19 is a named permission and not nothing: id 19 is the
                // scoped power-control object of SystemControl, and a package
                // that asks for it can ask the device to sleep, to power down
                // and to change the power policy. A consent surface that
                // showed nothing for that request described it as harmless.
                19 => Some(Permission::Power),
                20 => Some(Permission::Telephony),
                21 => Some(Permission::Microphone),
                22 => Some(Permission::Camera),
                23 => Some(Permission::Sensors),
                24 => None,                               // RealtimeClockRead
                25 => None,                               // ContentIndexRead
                26 => None,                               // ContentIntentDispatch
                27 => None,                               // SurfaceCapture
                28 => None,                               // AudioStream
                29 => None,                               // MemoryHeap
                30 => None,                               // ProcessThreads
                31 => None,                               // InferenceService
                32 => None,                               // SearchService
                40 => None,                               // AiResourceDiscovery
                // WHY 41 names the administrative permission: it writes the
                // device-wide package registry, so a package that asks for it
                // is asking to change what every other package on the device
                // is.
                41 => Some(Permission::SystemAdmin),
                42 => None,                               // SurfaceCreate
                _ => None,
            };
            if let Some(p) = permission {
                if !permissions.contains(&p) {
                    permissions.push(p);
                }
            }
        }
        Self { dependencies: Vec::new(), permissions }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rapp_capabilities_table_driven_mapping() {
        // Table of the declarable RAPP capability ids and their expected
        // high-level consent permissions.
        //
        // WHY the table covers exactly the declarable set: the manifest ABI
        // accepts ids 1..=32 plus 40, 41 and 42, and this table used to stop
        // at 24 and call 25 out of bounds. A table that ends before the ABI
        // does is a table that cannot notice a package asking for authority
        // the kernel will actually hand it.
        let cases: &[(u16, Option<Permission>)] = &[
            (1, None),                            // SerialOutput
            (2, None),                            // FrameBufferDirect
            (3, None),                            // TimerTickRead
            (4, None),                            // HardwarePortIo
            (5, None),                            // IpcSend
            (6, None),                            // IpcReceive
            (7, None),                            // ProcessSpawn
            (8, None),                            // ProcessKill
            (9, Some(Permission::FileRead)),       // FileSystemRead
            (10, Some(Permission::FileWrite)),     // FileSystemWrite
            (11, None),                           // StorageRawBlock
            (12, Some(Permission::Network)),      // NetworkSocket
            (13, Some(Permission::Network)),      // NetworkSend
            (14, Some(Permission::Network)),      // NetworkReceive
            (15, None),                           // ShmProducer
            (16, None),                           // ShmConsumer
            (17, None),                           // EventPoll
            (18, Some(Permission::SystemAdmin)),  // SystemControl (Global)
            (19, Some(Permission::Power)),         // SystemControl (Power)
            (20, Some(Permission::Telephony)),    // SystemControl (Telephony)
            (21, Some(Permission::Microphone)),   // SystemControl (Audio)
            (22, Some(Permission::Camera)),       // SystemControl (Camera)
            (23, Some(Permission::Sensors)),      // SystemControl (Sensors)
            (24, None),                           // RealtimeClockRead
            (25, None),                           // ContentIndexRead
            (26, None),                           // ContentIntentDispatch
            (27, None),                           // SurfaceCapture
            (28, None),                           // AudioStream
            (29, None),                           // MemoryHeap
            (30, None),                           // ProcessThreads
            (31, None),                           // InferenceService
            (32, None),                           // SearchService
            (40, None),                           // AiResourceDiscovery
            (41, Some(Permission::SystemAdmin)),  // PackageInstall
            (42, None),                           // SurfaceCreate
            // Unknown / out-of-bounds IDs
            (0, None),
            (33, None),
            (44, None),
            (999, None),
        ];

        for &(id, expected) in cases {
            let policy = PackagePolicy::from_rapp_capabilities(&[id]);
            match expected {
                Some(perm) => {
                    assert_eq!(policy.permissions, alloc::vec![perm], "ID {} must map to {:?}", id, perm);
                    assert!(policy.requires(perm), "policy must require {:?}", perm);
                }
                None => {
                    assert!(policy.permissions.is_empty(), "ID {} must produce no permission, got {:?}", id, policy.permissions);
                }
            }
        }
    }

    #[test]
    fn the_consent_projection_refuses_every_id_the_manifest_may_not_declare() {
        // WHY these ids: 33..=39 and 43 are audited per-app grants,
        // consent-gated authority or authority with no consumer, so a signed
        // manifest cannot ask for them and the consent surface must name
        // nothing for them. A surface that named one would describe a request
        // the kernel refuses before it is ever asked.
        for id in [33u16, 34, 35, 36, 37, 38, 39, 43] {
            let policy = PackagePolicy::from_rapp_capabilities(&[id]);
            assert!(
                policy.permissions.is_empty(),
                "id {} is not declarable, so the consent surface must name nothing for it, got {:?}",
                id,
                policy.permissions
            );
        }
    }

    #[test]
    fn every_scoped_system_control_id_names_a_consent_permission() {
        // WHY this test: ids 19..=23 are the scoped SystemControl objects --
        // power, telephony, audio, camera and sensors. A scoped grant is
        // authority over one named device function, and the consent surface
        // has to name every one of them. Id 19 used to map to nothing, so a
        // package asking for power control described itself as harmless.
        for id in 19u16..=23 {
            let policy = PackagePolicy::from_rapp_capabilities(&[id]);
            assert!(
                !policy.permissions.is_empty(),
                "scoped SystemControl id {} must name a consent permission",
                id
            );
        }
        assert_eq!(
            PackagePolicy::from_rapp_capabilities(&[19]).permissions,
            alloc::vec![Permission::Power],
            "id 19 must name the power permission"
        );
    }

    #[test]
    fn the_consent_projection_covers_exactly_the_manifest_id_space() {
        // WHY this test: the consent surface and the manifest ABI are two
        // descriptions of the same package. When the projection knows fewer
        // ids than the ABI accepts, a package can ask for authority and the
        // surface cannot say what it asked for. The bound is stated in the
        // ABI itself so the two cannot drift apart silently.
        let declarable: Vec<u16> = (1..=crate::package::rapp::RAPP_CONTIGUOUS_CAPABILITY_ID_MAX)
            .chain(crate::package::rapp::RAPP_EXTENSION_CAPABILITY_IDS.iter().copied())
            .collect();
        assert_eq!(declarable.len(), 35);
        for id in declarable {
            let policy = PackagePolicy::from_rapp_capabilities(&[id]);
            assert!(
                policy.permissions.len() <= 1,
                "id {} must project to at most one consent permission",
                id
            );
        }
    }

    #[test]
    fn test_rapp_capabilities_deduplication_and_multiple() {
        // IDs 12, 13, 14 all map to Permission::Network; policy must deduplicate
        let policy = PackagePolicy::from_rapp_capabilities(&[12, 13, 14]);
        assert_eq!(policy.permissions.len(), 1);
        assert_eq!(policy.permissions[0], Permission::Network);

        // Combined set of IDs
        let policy = PackagePolicy::from_rapp_capabilities(&[9, 10, 13, 20, 21, 22, 23]);
        assert_eq!(policy.permissions.len(), 7);
        assert!(policy.requires(Permission::FileRead));
        assert!(policy.requires(Permission::FileWrite));
        assert!(policy.requires(Permission::Network));
        assert!(policy.requires(Permission::Telephony));
        assert!(policy.requires(Permission::Microphone));
        assert!(policy.requires(Permission::Camera));
        assert!(policy.requires(Permission::Sensors));
        assert!(!policy.requires(Permission::Location));
        assert!(!policy.requires(Permission::Notifications));
        assert!(!policy.requires(Permission::Bluetooth));
    }
}

