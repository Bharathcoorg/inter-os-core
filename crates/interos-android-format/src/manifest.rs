// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android Package Manifest & Permission Model
//!
//! Parses Android application manifests and translates Android declared
//! permissions into fine-grained Inter OS zero-trust capability tokens.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;

use super::xml::{AxmlDocument, AxmlElement, AxmlError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityType {
    IpcSend,
    FileSystemRead,
    FileSystemWrite,
    NetworkSocket,
    AudioStream,
    CameraCapture,
    Sensors,
    TelephonyRead,
    TelephonyCall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    pub const READ: Rights = Rights(1);
    pub const WRITE: Rights = Rights(2);
    pub const EXECUTE: Rights = Rights(4);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub id: CapabilityId,
    pub cap_type: CapabilityType,
    pub rights: Rights,
    pub object_id: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CapabilityTable {
    capabilities: Vec<Capability>,
    max_slots: usize,
}

impl CapabilityTable {
    pub fn new(max_slots: usize) -> Self {
        Self {
            capabilities: Vec::with_capacity(max_slots),
            max_slots,
        }
    }

    pub fn insert(&mut self, cap: Capability) -> Result<usize, ()> {
        if self.capabilities.len() >= self.max_slots {
            return Err(());
        }
        let slot = self.capabilities.len();
        self.capabilities.push(cap);
        Ok(slot)
    }

    pub fn authorize_object(&self, cap_type: CapabilityType, rights: Rights, object_id: u64) -> bool {
        self.capabilities.iter().any(|c| {
            c.cap_type == cap_type && (c.rights.0 & rights.0) == rights.0 && (c.object_id == 0 || c.object_id == object_id)
        })
    }

    /// Strictly verifies that the capability is held for this specific non-zero object ID.
    pub fn authorize_exact_object(&self, cap_type: CapabilityType, rights: Rights, object_id: u64) -> bool {
        self.capabilities.iter().any(|c| {
            c.cap_type == cap_type && (c.rights.0 & rights.0) == rights.0 && c.object_id == object_id && object_id != 0
        })
    }

    pub fn authorize_capability(&self, cap_type: CapabilityType, rights: Rights) -> bool {
        self.capabilities.iter().any(|c| {
            c.cap_type == cap_type && (c.rights.0 & rights.0) == rights.0
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityLaunchMode {
    Standard,
    SingleTop,
    SingleTask,
    SingleInstance,
    SingleInstancePerTask,
}

impl ActivityLaunchMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "standard" => Some(Self::Standard),
            "singleTop" => Some(Self::SingleTop),
            "singleTask" => Some(Self::SingleTask),
            "singleInstance" => Some(Self::SingleInstance),
            "singleInstancePerTask" => Some(Self::SingleInstancePerTask),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentFilter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
}

impl IntentFilter {
    pub fn is_launcher(&self) -> bool {
        self.actions
            .iter()
            .any(|action| action == "android.intent.action.MAIN")
            && self
                .categories
                .iter()
                .any(|category| category == "android.intent.category.LAUNCHER")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityDeclaration {
    pub name: String,
    pub class_name: String,
    pub exported: Option<bool>,
    pub launch_mode: ActivityLaunchMode,
    pub intent_filters: Vec<IntentFilter>,
}

impl ActivityDeclaration {
    pub fn is_exported(&self) -> bool {
        self.exported
            .unwrap_or_else(|| !self.intent_filters.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityAlias {
    pub name: String,
    pub class_name: String,
    pub target_activity: String,
    pub target_class_name: String,
    pub exported: Option<bool>,
    pub launch_mode: ActivityLaunchMode,
    pub intent_filters: Vec<IntentFilter>,
}

impl ActivityAlias {
    pub fn is_exported(&self) -> bool {
        self.exported
            .unwrap_or_else(|| !self.intent_filters.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LauncherActivity {
    pub declared_name: String,
    pub class_name: String,
    pub via_alias: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestParseError {
    MalformedXml,
    MissingRoot,
    InvalidRoot,
    MissingPackage,
    InvalidVersionCode,
    InvalidTargetSdk,
    MissingComponentName,
    InvalidComponentName,
    DuplicateComponent,
    InvalidLaunchMode,
    InvalidExported,
    MissingAliasTarget,
    UnknownAliasTarget,
    MissingIntentName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidManifest {
    /// Android unique package identifier (e.g. `com.whatsapp.android`).
    pub package_name: String,
    /// Android version code.
    pub version_code: u32,
    /// Android target SDK API level.
    pub target_sdk: u32,
    /// Declared Android permissions (e.g. `android.permission.INTERNET`).
    pub permissions: Vec<String>,
    pub activities: Vec<ActivityDeclaration>,
    pub activity_aliases: Vec<ActivityAlias>,
}

impl AndroidManifest {
    /// Creates a new Android manifest instance.
    pub fn new(package_name: &str, version_code: u32, target_sdk: u32) -> Self {
        Self {
            package_name: String::from(package_name),
            version_code,
            target_sdk,
            permissions: Vec::new(),
            activities: Vec::new(),
            activity_aliases: Vec::new(),
        }
    }

    pub fn parse_axml(data: &[u8]) -> Result<Self, ManifestParseError> {
        let document = AxmlDocument::parse(data).map_err(|error| match error {
            AxmlError::TooSmall
            | AxmlError::InvalidHeader
            | AxmlError::MalformedChunk
            | AxmlError::MalformedStringPool
            | AxmlError::UnexpectedEof
            | AxmlError::UnbalancedTags => ManifestParseError::MalformedXml,
        })?;
        Self::from_axml_document(&document)
    }

    pub fn from_axml_document(document: &AxmlDocument) -> Result<Self, ManifestParseError> {
        let root = document.root.as_ref().ok_or(ManifestParseError::MissingRoot)?;
        if root.tag != "manifest" {
            return Err(ManifestParseError::InvalidRoot);
        }
        let package_name = root
            .get_attr_string("package")
            .filter(|value| !value.is_empty())
            .ok_or(ManifestParseError::MissingPackage)?
            .to_string();
        let version_code = match root.get_attr("versionCode") {
            Some(attribute) => parse_manifest_integer(attribute, ManifestParseError::InvalidVersionCode)?,
            None => 1,
        };
        let target_sdk = match root
            .children
            .iter()
            .find(|element| element.tag == "uses-sdk")
            .and_then(|element| element.get_attr("targetSdkVersion"))
        {
            Some(attribute) => {
                parse_manifest_integer(attribute, ManifestParseError::InvalidTargetSdk)?
            }
            None => 34,
        };

        let mut manifest = Self::new(&package_name, version_code, target_sdk);
        for element in &root.children {
            if element.tag == "uses-permission" {
                let permission = element
                    .get_attr_string("name")
                    .filter(|value| !value.is_empty())
                    .ok_or(ManifestParseError::MissingIntentName)?;
                manifest.add_permission(permission);
            }
        }

        for application in root.children.iter().filter(|element| element.tag == "application") {
            for element in &application.children {
                match element.tag.as_str() {
                    "activity" => {
                        let activity = parse_activity(element, &package_name)?;
                        if manifest
                            .activities
                            .iter()
                            .any(|existing| existing.class_name == activity.class_name)
                        {
                            return Err(ManifestParseError::DuplicateComponent);
                        }
                        manifest.activities.push(activity);
                    }
                    "activity-alias" => {
                        let alias = parse_activity_alias(element, &package_name)?;
                        if manifest
                            .activity_aliases
                            .iter()
                            .any(|existing| existing.class_name == alias.class_name)
                        {
                            return Err(ManifestParseError::DuplicateComponent);
                        }
                        manifest.activity_aliases.push(alias);
                    }
                    _ => {}
                }
            }
        }

        for alias in &manifest.activity_aliases {
            if !manifest
                .activities
                .iter()
                .any(|activity| activity.class_name == alias.target_class_name)
            {
                return Err(ManifestParseError::UnknownAliasTarget);
            }
        }

        Ok(manifest)
    }

    pub fn launcher_activity(&self) -> Option<LauncherActivity> {
        let mut candidates = Vec::new();
        for activity in &self.activities {
            if activity
                .intent_filters
                .iter()
                .any(IntentFilter::is_launcher)
            {
                candidates.push(LauncherActivity {
                    declared_name: activity.name.clone(),
                    class_name: activity.class_name.clone(),
                    via_alias: false,
                });
            }
        }
        for alias in &self.activity_aliases {
            if alias.intent_filters.iter().any(IntentFilter::is_launcher) {
                candidates.push(LauncherActivity {
                    declared_name: alias.name.clone(),
                    class_name: alias.target_class_name.clone(),
                    via_alias: true,
                });
            }
        }
        candidates.sort_by(|left, right| {
            left.class_name
                .cmp(&right.class_name)
                .then_with(|| left.declared_name.cmp(&right.declared_name))
                .then_with(|| match (left.via_alias, right.via_alias) {
                    (false, true) => Ordering::Less,
                    (true, false) => Ordering::Greater,
                    _ => Ordering::Equal,
                })
        });
        candidates.into_iter().next()
    }

    /// Adds a declared permission request to the manifest.
    pub fn add_permission(&mut self, permission: &str) {
        self.permissions.push(String::from(permission));
    }

    /// Translates declared Android permissions into Inter OS capability tokens.
    ///
    /// Zone 4 Security Policy:
    /// Android permissions do NOT grant ambient access. Each permission is mapped
    /// to an explicit, unforgeable capability token strictly bounded to the container.
    pub fn map_to_capabilities(&self, base_cap_id: u64) -> Vec<Capability> {
        let mut caps = Vec::new();
        let mut cap_id = base_cap_id;

        for perm in &self.permissions {
            match perm.as_str() {
                "android.permission.INTERNET" => {
                    caps.push(Capability {
                        id: CapabilityId(cap_id),
                        cap_type: CapabilityType::IpcSend,
                        rights: Rights::WRITE,
                        object_id: 0x9001, // Bounded to network proxy gateway
                    });
                    cap_id += 1;
                }
                "android.permission.READ_EXTERNAL_STORAGE" => {
                    caps.push(Capability {
                        id: CapabilityId(cap_id),
                        cap_type: CapabilityType::FileSystemRead,
                        rights: Rights::READ,
                        object_id: 0x8001, // Bounded strictly to /sdcard virtual sandbox
                    });
                    cap_id += 1;
                }
                "android.permission.WRITE_EXTERNAL_STORAGE" => {
                    caps.push(Capability {
                        id: CapabilityId(cap_id),
                        cap_type: CapabilityType::FileSystemWrite,
                        rights: Rights::WRITE,
                        object_id: 0x8001, // Bounded strictly to /sdcard virtual sandbox
                    });
                    cap_id += 1;
                }
                _ => {
                    // Unknown or sensitive permissions remain unmapped without user grant
                }
            }
        }

        caps
    }
}

fn parse_manifest_integer(
    attribute: &super::xml::AxmlAttribute,
    error: ManifestParseError,
) -> Result<u32, ManifestParseError> {
    if attribute.data_type == 0x10 {
        return Ok(attribute.data_value);
    }
    attribute
        .raw_value
        .as_deref()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(error)
}

fn parse_manifest_exported(element: &AxmlElement) -> Result<Option<bool>, ManifestParseError> {
    let Some(attribute) = element.get_attr("exported") else {
        return Ok(None);
    };
    if attribute.data_type == 0x12 {
        return Ok(Some(attribute.data_value != 0));
    }
    match attribute.raw_value.as_deref() {
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        _ => Err(ManifestParseError::InvalidExported),
    }
}

fn parse_manifest_launch_mode(element: &AxmlElement) -> Result<ActivityLaunchMode, ManifestParseError> {
    match element.get_attr_string("launchMode") {
        Some(value) => ActivityLaunchMode::parse(value).ok_or(ManifestParseError::InvalidLaunchMode),
        None => Ok(ActivityLaunchMode::Standard),
    }
}

fn parse_manifest_intent_filters(element: &AxmlElement) -> Result<Vec<IntentFilter>, ManifestParseError> {
    let mut filters = Vec::new();
    for filter in element
        .children
        .iter()
        .filter(|child| child.tag == "intent-filter")
    {
        let mut actions = Vec::new();
        let mut categories = Vec::new();
        for child in &filter.children {
            let value = child
                .get_attr_string("name")
                .filter(|name| !name.is_empty())
                .ok_or(ManifestParseError::MissingIntentName)?;
            match child.tag.as_str() {
                "action" => actions.push(value.to_string()),
                "category" => categories.push(value.to_string()),
                _ => {}
            }
        }
        filters.push(IntentFilter { actions, categories });
    }
    Ok(filters)
}

fn manifest_component_class_name(package_name: &str, name: &str) -> Result<String, ManifestParseError> {
    if name.is_empty() {
        return Err(ManifestParseError::MissingComponentName);
    }
    if name
        .chars()
        .any(|character| character.is_whitespace() || matches!(character, '/' | ';' | '[' | ']'))
    {
        return Err(ManifestParseError::InvalidComponentName);
    }
    let qualified = if let Some(relative) = name.strip_prefix('.') {
        if relative.is_empty() {
            return Err(ManifestParseError::InvalidComponentName);
        }
        if relative.contains("..") {
            return Err(ManifestParseError::InvalidComponentName);
        }
        alloc::format!("{}.{}", package_name, relative)
    } else if name.contains('.') {
        if name.contains("..") {
            return Err(ManifestParseError::InvalidComponentName);
        }
        name.to_string()
    } else {
        alloc::format!("{}.{}", package_name, name)
    };
    // WHY the package name is not judged here: whether a package name can be
    // an application identity is decided where an identity is accepted
    // (`is_valid_package_name`, and again by the kernel before it makes a
    // private directory). A manifest that was refused for an unusable package
    // name would be reported as a malformed manifest instead of the identity
    // problem it is, and the class name it carries is never used as a path.
    Ok(qualified)
}

fn parse_activity(
    element: &AxmlElement,
    package_name: &str,
) -> Result<ActivityDeclaration, ManifestParseError> {
    let name = element
        .get_attr_string("name")
        .filter(|value| !value.is_empty())
        .ok_or(ManifestParseError::MissingComponentName)?;
    let class_name = manifest_component_class_name(package_name, name)?;
    Ok(ActivityDeclaration {
        name: name.to_string(),
        class_name: alloc::format!("L{};", class_name.replace('.', "/")),
        exported: parse_manifest_exported(element)?,
        launch_mode: parse_manifest_launch_mode(element)?,
        intent_filters: parse_manifest_intent_filters(element)?,
    })
}

fn parse_activity_alias(
    element: &AxmlElement,
    package_name: &str,
) -> Result<ActivityAlias, ManifestParseError> {
    let name = element
        .get_attr_string("name")
        .filter(|value| !value.is_empty())
        .ok_or(ManifestParseError::MissingComponentName)?;
    let target_activity = element
        .get_attr_string("targetActivity")
        .filter(|value| !value.is_empty())
        .ok_or(ManifestParseError::MissingAliasTarget)?;
    let target_qualified = manifest_component_class_name(package_name, target_activity)?;
    let class_name = manifest_component_class_name(package_name, name)?;
    Ok(ActivityAlias {
        name: name.to_string(),
        target_activity: target_activity.to_string(),
        target_class_name: alloc::format!("L{};", target_qualified.replace('.', "/")),
        exported: parse_manifest_exported(element)?,
        launch_mode: parse_manifest_launch_mode(element)?,
        intent_filters: parse_manifest_intent_filters(element)?,
        class_name: alloc::format!("L{};", class_name.replace('.', "/")),
    })
}
