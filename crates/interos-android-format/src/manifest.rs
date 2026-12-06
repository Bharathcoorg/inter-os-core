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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntentFilter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub schemes: Vec<String>,
    pub mime_types: Vec<String>,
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
    pub enabled: Option<bool>,
    pub launch_mode: ActivityLaunchMode,
    pub intent_filters: Vec<IntentFilter>,
}

impl ActivityDeclaration {
    pub fn is_exported(&self) -> bool {
        self.exported
            .unwrap_or_else(|| !self.intent_filters.is_empty())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    fn class_name_to_dotted(&self) -> String {
        self.class_name
            .strip_prefix('L')
            .and_then(|name| name.strip_suffix(';'))
            .map(|name| name.replace('/', "."))
            .unwrap_or_else(|| self.class_name.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityAlias {
    pub name: String,
    pub class_name: String,
    pub target_activity: String,
    pub target_class_name: String,
    pub exported: Option<bool>,
    pub enabled: Option<bool>,
    pub launch_mode: ActivityLaunchMode,
    pub intent_filters: Vec<IntentFilter>,
}

impl ActivityAlias {
    pub fn is_exported(&self) -> bool {
        self.exported
            .unwrap_or_else(|| !self.intent_filters.is_empty())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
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
    InvalidEnabled,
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
    pub application_enabled: Option<bool>,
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
            application_enabled: None,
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
            if let Some(enabled) =
                parse_manifest_bool_attr(application, "enabled", ManifestParseError::InvalidEnabled)?
            {
                manifest.application_enabled = Some(enabled);
            }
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
        if self.application_enabled == Some(false) {
            return None;
        }
        let mut candidates = Vec::new();
        for activity in &self.activities {
            if !activity.is_enabled() {
                continue;
            }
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
            if !alias.is_enabled() {
                continue;
            }
            if self
                .activities
                .iter()
                .any(|activity| activity.class_name == alias.target_class_name && !activity.is_enabled())
            {
                continue;
            }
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

    /// Finds an enabled activity the application itself declares.
    ///
    /// The requested name may be the manifest spelling (`.MainActivity`), the
    /// fully qualified class name (`com.example.MainActivity`), or the DEX
    /// descriptor (`Lcom/example/MainActivity;`). All three name the same
    /// component, and a host that received one spelling must not have to
    /// guess another.
    pub fn declared_activity(&self, requested: &str) -> Option<&ActivityDeclaration> {
        self.activities.iter().find(|activity| {
            activity.is_enabled()
                && (activity.name == requested
                    || activity.class_name == requested
                    || activity.class_name_to_dotted() == requested)
        })
    }

    /// The enabled activities this application declares, in manifest order.
    pub fn enabled_activities(&self) -> impl Iterator<Item = &ActivityDeclaration> {
        self.activities.iter().filter(|activity| activity.is_enabled())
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

fn parse_manifest_bool_attr(
    element: &AxmlElement,
    attr_name: &str,
    error: ManifestParseError,
) -> Result<Option<bool>, ManifestParseError> {
    let Some(attribute) = element.get_attr(attr_name) else {
        return Ok(None);
    };
    if attribute.data_type == 0x12 {
        return Ok(Some(attribute.data_value != 0));
    }
    match attribute.raw_value.as_deref() {
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        _ => Err(error),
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
        let mut schemes = Vec::new();
        let mut mime_types = Vec::new();
        for child in &filter.children {
            match child.tag.as_str() {
                "action" => {
                    let value = child
                        .get_attr_string("name")
                        .filter(|name| !name.is_empty())
                        .ok_or(ManifestParseError::MissingIntentName)?;
                    actions.push(value.to_string());
                }
                "category" => {
                    let value = child
                        .get_attr_string("name")
                        .filter(|name| !name.is_empty())
                        .ok_or(ManifestParseError::MissingIntentName)?;
                    categories.push(value.to_string());
                }
                "data" => {
                    if let Some(scheme) = child.get_attr_string("scheme").filter(|s| !s.is_empty()) {
                        schemes.push(scheme.to_string());
                    }
                    if let Some(mime_type) =
                        child.get_attr_string("mimeType").filter(|m| !m.is_empty())
                    {
                        mime_types.push(mime_type.to_string());
                    }
                }
                _ => {}
            }
        }
        filters.push(IntentFilter {
            actions,
            categories,
            schemes,
            mime_types,
        });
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
        exported: parse_manifest_bool_attr(element, "exported", ManifestParseError::InvalidExported)?,
        enabled: parse_manifest_bool_attr(element, "enabled", ManifestParseError::InvalidEnabled)?,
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
        exported: parse_manifest_bool_attr(element, "exported", ManifestParseError::InvalidExported)?,
        enabled: parse_manifest_bool_attr(element, "enabled", ManifestParseError::InvalidEnabled)?,
        launch_mode: parse_manifest_launch_mode(element)?,
        intent_filters: parse_manifest_intent_filters(element)?,
        class_name: alloc::format!("L{};", class_name.replace('.', "/")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::{AxmlAttribute, AxmlDocument, AxmlElement};

    fn attr_str(name: &str, value: &str) -> (String, AxmlAttribute) {
        (
            String::from(name),
            AxmlAttribute {
                namespace: None,
                name: String::from(name),
                raw_value: Some(String::from(value)),
                data_type: 0x03,
                data_value: 0,
                resource_id: 0,
            },
        )
    }

    fn attr_bool(name: &str, value: bool) -> (String, AxmlAttribute) {
        (
            String::from(name),
            AxmlAttribute {
                namespace: None,
                name: String::from(name),
                raw_value: None,
                data_type: 0x12,
                data_value: if value { 0xFFFF_FFFF } else { 0 },
                resource_id: 0,
            },
        )
    }

    fn elem(tag: &str, attrs: Vec<(String, AxmlAttribute)>, children: Vec<AxmlElement>) -> AxmlElement {
        let mut node = AxmlElement::new(String::from(tag), None);
        for (k, v) in attrs {
            node.attributes.insert(k, v);
        }
        node.children = children;
        node
    }

    fn launcher_filter() -> AxmlElement {
        elem(
            "intent-filter",
            Vec::new(),
            alloc::vec![
                elem("action", alloc::vec![attr_str("name", "android.intent.action.MAIN")], Vec::new()),
                elem("category", alloc::vec![attr_str("name", "android.intent.category.LAUNCHER")], Vec::new()),
            ],
        )
    }

    #[test]
    fn intent_filter_parses_data_scheme_and_mime_type_without_name() {
        let dial_filter = elem(
            "intent-filter",
            Vec::new(),
            alloc::vec![
                elem("action", alloc::vec![attr_str("name", "android.intent.action.VIEW")], Vec::new()),
                elem("category", alloc::vec![attr_str("name", "android.intent.category.DEFAULT")], Vec::new()),
                elem("data", alloc::vec![attr_str("scheme", "tel")], Vec::new()),
                elem(
                    "data",
                    alloc::vec![attr_str("mimeType", "vnd.android.cursor.dir/calls")],
                    Vec::new(),
                ),
            ],
        );
        let doc = AxmlDocument {
            root: Some(elem(
                "manifest",
                alloc::vec![attr_str("package", "com.android.dialer")],
                alloc::vec![elem(
                    "application",
                    Vec::new(),
                    alloc::vec![elem(
                        "activity",
                        alloc::vec![attr_str("name", ".DialtactsActivity")],
                        alloc::vec![launcher_filter(), dial_filter],
                    )],
                )],
            )),
        };

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest with <data> must parse");
        assert_eq!(manifest.activities.len(), 1);
        let data_filter = &manifest.activities[0].intent_filters[1];
        assert_eq!(data_filter.actions, alloc::vec!["android.intent.action.VIEW"]);
        assert_eq!(data_filter.categories, alloc::vec!["android.intent.category.DEFAULT"]);
        assert_eq!(data_filter.schemes, alloc::vec!["tel"]);
        assert_eq!(data_filter.mime_types, alloc::vec!["vnd.android.cursor.dir/calls"]);
    }

    #[test]
    fn launcher_activity_skips_disabled_application_activities_and_aliases() {
        // 1. Disabled application returns None
        let disabled_app_doc = AxmlDocument {
            root: Some(elem(
                "manifest",
                alloc::vec![attr_str("package", "org.example.app")],
                alloc::vec![elem(
                    "application",
                    alloc::vec![attr_bool("enabled", false)],
                    alloc::vec![elem(
                        "activity",
                        alloc::vec![attr_str("name", ".MainActivity")],
                        alloc::vec![launcher_filter()],
                    )],
                )],
            )),
        };
        let disabled_app = AndroidManifest::from_axml_document(&disabled_app_doc).unwrap();
        assert_eq!(disabled_app.application_enabled, Some(false));
        assert_eq!(disabled_app.launcher_activity(), None);

        // 2. Disabled activity and alias targeting disabled activity are skipped; enabled fallback wins
        let mixed_doc = AxmlDocument {
            root: Some(elem(
                "manifest",
                alloc::vec![attr_str("package", "org.example.app")],
                alloc::vec![elem(
                    "application",
                    Vec::new(),
                    alloc::vec![
                        elem(
                            "activity",
                            alloc::vec![attr_str("name", ".AlphaDisabled"), attr_bool("enabled", false)],
                            alloc::vec![launcher_filter()],
                        ),
                        elem(
                            "activity-alias",
                            alloc::vec![
                                attr_str("name", ".AlphaAlias"),
                                attr_str("targetActivity", ".AlphaDisabled"),
                            ],
                            alloc::vec![launcher_filter()],
                        ),
                        elem(
                            "activity",
                            alloc::vec![attr_str("name", ".BetaTarget")],
                            Vec::new(),
                        ),
                        elem(
                            "activity-alias",
                            alloc::vec![
                                attr_str("name", ".BetaDisabledAlias"),
                                attr_str("targetActivity", ".BetaTarget"),
                                attr_bool("enabled", false),
                            ],
                            alloc::vec![launcher_filter()],
                        ),
                        elem(
                            "activity",
                            alloc::vec![attr_str("name", ".ZetaEnabled"), attr_bool("enabled", true)],
                            alloc::vec![launcher_filter()],
                        ),
                    ],
                )],
            )),
        };
        let mixed = AndroidManifest::from_axml_document(&mixed_doc).unwrap();
        let launcher = mixed.launcher_activity().expect("enabled fallback activity must launch");
        assert_eq!(launcher.class_name, "Lorg/example/app/ZetaEnabled;");
        assert!(!launcher.via_alias);
    }

    #[test]
    fn a_declared_activity_can_be_selected_without_a_launcher_filter() {
        let doc = AxmlDocument {
            root: Some(elem(
                "manifest",
                alloc::vec![attr_str("package", "org.example.hosted")],
                alloc::vec![elem(
                    "application",
                    Vec::new(),
                    alloc::vec![
                        elem(
                            "activity",
                            alloc::vec![attr_str("name", ".DetailsActivity")],
                            Vec::new(),
                        ),
                        elem(
                            "activity",
                            alloc::vec![attr_str("name", ".SettingsActivity")],
                            Vec::new(),
                        ),
                    ],
                )],
            )),
        };

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        assert!(manifest.launcher_activity().is_none());
        let selected = manifest
            .declared_activity("org.example.hosted.SettingsActivity")
            .expect("the host-selected activity is declared");
        assert_eq!(selected.class_name, "Lorg/example/hosted/SettingsActivity;");
        assert!(manifest.declared_activity(".DetailsActivity").is_some());
        assert!(manifest.declared_activity("Lorg/example/hosted/DetailsActivity;").is_some());
        assert!(manifest.declared_activity(".MissingActivity").is_none());
    }

    #[test]
    fn several_launcher_activities_select_one_deterministically() {
        let doc = AxmlDocument {
            root: Some(elem(
                "manifest",
                alloc::vec![attr_str("package", "org.example.launchers")],
                alloc::vec![elem(
                    "application",
                    Vec::new(),
                    alloc::vec![
                        elem(
                            "activity",
                            alloc::vec![attr_str("name", ".ZActivity")],
                            alloc::vec![launcher_filter()],
                        ),
                        elem(
                            "activity",
                            alloc::vec![attr_str("name", ".AActivity")],
                            alloc::vec![launcher_filter()],
                        ),
                    ],
                )],
            )),
        };

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        let launcher = manifest.launcher_activity().expect("a launcher is declared");
        assert_eq!(launcher.class_name, "Lorg/example/launchers/AActivity;");
        assert_eq!(
            manifest.launcher_activity(),
            Some(launcher),
            "the same manifest always selects the same launcher"
        );
    }
}
