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
    pub permission: Option<String>,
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
        class_name_to_dotted(&self.class_name)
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

/// A service an application declares.
///
/// WHY the shape mirrors [`ActivityDeclaration`]: a service is named,
/// qualified against the package, exported, enabled, guarded by a
/// permission and reachable through intent filters, and the platform has to
/// read it the way it reads an activity -- through one rule, not through a
/// second, looser path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDeclaration {
    pub name: String,
    pub class_name: String,
    pub exported: Option<bool>,
    pub enabled: Option<bool>,
    pub permission: Option<String>,
    pub intent_filters: Vec<IntentFilter>,
}

impl ServiceDeclaration {
    pub fn is_exported(&self) -> bool {
        self.exported
            .unwrap_or_else(|| !self.intent_filters.is_empty())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    /// Whether the requested spelling names this service.
    pub fn matches(&self, requested: &str) -> bool {
        component_matches(&self.name, &self.class_name, requested)
    }
}

/// A broadcast receiver an application declares.
///
/// WHY this is its own kind rather than a service with another tag: a
/// receiver is reached by a broadcast, not by a bound call, and a caller
/// asking what an application declares has to be able to say which of the
/// two it is looking at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverDeclaration {
    pub name: String,
    pub class_name: String,
    pub exported: Option<bool>,
    pub enabled: Option<bool>,
    pub permission: Option<String>,
    pub intent_filters: Vec<IntentFilter>,
}

impl ReceiverDeclaration {
    pub fn is_exported(&self) -> bool {
        self.exported
            .unwrap_or_else(|| !self.intent_filters.is_empty())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    /// Whether the requested spelling names this receiver.
    pub fn matches(&self, requested: &str) -> bool {
        component_matches(&self.name, &self.class_name, requested)
    }
}

/// A content provider an application declares.
///
/// WHY the read and write permissions are kept apart: a provider can be
/// reachable for reading and closed for writing, and one field for both
/// would have to invent a single answer for two different questions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderDeclaration {
    pub name: String,
    pub class_name: String,
    pub exported: Option<bool>,
    pub enabled: Option<bool>,
    pub read_permission: Option<String>,
    pub write_permission: Option<String>,
    /// The authorities the provider answers for. One declaration may carry
    /// several, spelled `;`-separated in the manifest.
    pub authorities: Vec<String>,
}

impl ProviderDeclaration {
    pub fn is_exported(&self) -> bool {
        // WHY a provider that says nothing is not exported: the rule the
        // activity model uses is "a component with an intent filter is
        // exported, a component without one is not", and a provider declares
        // no intent filter.
        self.exported.unwrap_or(false)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    /// Whether the requested spelling names this provider.
    pub fn matches(&self, requested: &str) -> bool {
        component_matches(&self.name, &self.class_name, requested)
    }
}

/// One declared component, named by the kind it was declared as.
///
/// WHY the kind travels with the component: a caller that found a class
/// name has to be able to say whether it is a service, a receiver or a
/// provider, and the class name alone does not say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaredComponent {
    Service(ServiceDeclaration),
    Receiver(ReceiverDeclaration),
    Provider(ProviderDeclaration),
}

impl DeclaredComponent {
    /// The DEX class descriptor of the component.
    pub fn class_name(&self) -> &str {
        match self {
            DeclaredComponent::Service(service) => &service.class_name,
            DeclaredComponent::Receiver(receiver) => &receiver.class_name,
            DeclaredComponent::Provider(provider) => &provider.class_name,
        }
    }

    pub fn is_exported(&self) -> bool {
        match self {
            DeclaredComponent::Service(service) => service.is_exported(),
            DeclaredComponent::Receiver(receiver) => receiver.is_exported(),
            DeclaredComponent::Provider(provider) => provider.is_exported(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        match self {
            DeclaredComponent::Service(service) => service.is_enabled(),
            DeclaredComponent::Receiver(receiver) => receiver.is_enabled(),
            DeclaredComponent::Provider(provider) => provider.is_enabled(),
        }
    }
}

/// The application components a manifest declares, as one report.
///
/// WHY one report: a caller asking what an application declares asks about
/// its services, receivers and providers together, and three separate
/// answers would let it answer with a partial picture.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeclaredComponents {
    pub services: Vec<ServiceDeclaration>,
    pub receivers: Vec<ReceiverDeclaration>,
    pub providers: Vec<ProviderDeclaration>,
}

impl DeclaredComponents {
    /// Whether the application declared no service, receiver or provider.
    pub fn is_empty(&self) -> bool {
        self.services.is_empty() && self.receivers.is_empty() && self.providers.is_empty()
    }

    /// How many components the application declared in total.
    pub fn len(&self) -> usize {
        self.services.len() + self.receivers.len() + self.providers.len()
    }

    /// Finds one declared component by class name.
    ///
    /// WHY the same spellings are accepted as for an activity: a host may
    /// hold the manifest spelling (`.SyncService`), the qualified class
    /// name (`com.example.SyncService`) or the DEX descriptor
    /// (`Lcom/example/SyncService;`), and all three name one component.
    pub fn find(&self, requested: &str) -> Option<DeclaredComponent> {
        if let Some(service) = self.services.iter().find(|service| service.matches(requested)) {
            return Some(DeclaredComponent::Service(service.clone()));
        }
        if let Some(receiver) = self
            .receivers
            .iter()
            .find(|receiver| receiver.matches(requested))
        {
            return Some(DeclaredComponent::Receiver(receiver.clone()));
        }
        self.providers
            .iter()
            .find(|provider| provider.matches(requested))
            .cloned()
            .map(DeclaredComponent::Provider)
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
    pub services: Vec<ServiceDeclaration>,
    pub receivers: Vec<ReceiverDeclaration>,
    pub providers: Vec<ProviderDeclaration>,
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
            services: Vec::new(),
            receivers: Vec::new(),
            providers: Vec::new(),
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
                    "service" => {
                        let service = parse_service(element, &package_name)?;
                        if manifest
                            .services
                            .iter()
                            .any(|existing| existing.class_name == service.class_name)
                        {
                            return Err(ManifestParseError::DuplicateComponent);
                        }
                        manifest.services.push(service);
                    }
                    "receiver" => {
                        let receiver = parse_receiver(element, &package_name)?;
                        if manifest
                            .receivers
                            .iter()
                            .any(|existing| existing.class_name == receiver.class_name)
                        {
                            return Err(ManifestParseError::DuplicateComponent);
                        }
                        manifest.receivers.push(receiver);
                    }
                    "provider" => {
                        let provider = parse_provider(element, &package_name)?;
                        if manifest
                            .providers
                            .iter()
                            .any(|existing| existing.class_name == provider.class_name)
                        {
                            return Err(ManifestParseError::DuplicateComponent);
                        }
                        manifest.providers.push(provider);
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

    /// The services, receivers and providers this application declares.
    ///
    /// WHY the components are reported and not run: a manifest says what an
    /// application offers, and knowing that a service was declared is not a
    /// claim that the service was ever started.
    pub fn declared_components(&self) -> DeclaredComponents {
        DeclaredComponents {
            services: self.services.clone(),
            receivers: self.receivers.clone(),
            providers: self.providers.clone(),
        }
    }

    /// Finds one declared component by class name.
    pub fn declared_component(&self, requested: &str) -> Option<DeclaredComponent> {
        if let Some(service) = self
            .services
            .iter()
            .find(|service| service.matches(requested))
        {
            return Some(DeclaredComponent::Service(service.clone()));
        }
        if let Some(receiver) = self
            .receivers
            .iter()
            .find(|receiver| receiver.matches(requested))
        {
            return Some(DeclaredComponent::Receiver(receiver.clone()));
        }
        self.providers
            .iter()
            .find(|provider| provider.matches(requested))
            .cloned()
            .map(DeclaredComponent::Provider)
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
    let (name, class_name) = manifest_component_identity(element, package_name)?;
    Ok(ActivityDeclaration {
        name,
        class_name,
        exported: parse_manifest_bool_attr(element, "exported", ManifestParseError::InvalidExported)?,
        enabled: parse_manifest_bool_attr(element, "enabled", ManifestParseError::InvalidEnabled)?,
        permission: parse_manifest_optional_permission(element, "permission"),
        launch_mode: parse_manifest_launch_mode(element)?,
        intent_filters: parse_manifest_intent_filters(element)?,
    })
}

/// The declared name and the DEX class descriptor of one component.
///
/// WHY the two are kept together: the manifest spells a component relative
/// to its package (`.SyncService`) while the platform addresses it by class
/// (`Lcom/example/SyncService;`), and a component that could only be named
/// one way would be unreachable under the other.
fn manifest_component_identity(
    element: &AxmlElement,
    package_name: &str,
) -> Result<(String, String), ManifestParseError> {
    let name = element
        .get_attr_string("name")
        .filter(|value| !value.is_empty())
        .ok_or(ManifestParseError::MissingComponentName)?;
    let class_name = manifest_component_class_name(package_name, name)?;
    Ok((
        name.to_string(),
        alloc::format!("L{};", class_name.replace('.', "/")),
    ))
}

/// The dotted spelling of a DEX class descriptor.
fn class_name_to_dotted(class_name: &str) -> String {
    class_name
        .strip_prefix('L')
        .and_then(|name| name.strip_suffix(';'))
        .map(|name| name.replace('/', "."))
        .unwrap_or_else(|| String::from(class_name))
}

/// Whether a requested spelling names one component.
///
/// WHY three spellings are accepted: a host may hold the manifest spelling
/// (`.SyncService`), the qualified class name (`com.example.SyncService`)
/// or the DEX descriptor (`Lcom/example/SyncService;`), and all three name
/// the same component.
fn component_matches(name: &str, class_name: &str, requested: &str) -> bool {
    name == requested
        || class_name == requested
        || class_name_to_dotted(class_name) == requested
}

/// The permission an attribute names, if it names one.
fn parse_manifest_optional_permission(element: &AxmlElement, attr_name: &str) -> Option<String> {
    element
        .get_attr_string(attr_name)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
}

/// The authorities a provider answers for.
///
/// WHY the list is split: one provider declaration may spell several
/// authorities, separated by `;`, and keeping them together as one string
/// would make a caller answer "which authority?" by searching text.
fn parse_manifest_authorities(element: &AxmlElement) -> Vec<String> {
    element
        .get_attr_string("authorities")
        .map(|value| {
            value
                .split(';')
                .map(str::trim)
                .filter(|authority| !authority.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_service(
    element: &AxmlElement,
    package_name: &str,
) -> Result<ServiceDeclaration, ManifestParseError> {
    let (name, class_name) = manifest_component_identity(element, package_name)?;
    Ok(ServiceDeclaration {
        name,
        class_name,
        exported: parse_manifest_bool_attr(element, "exported", ManifestParseError::InvalidExported)?,
        enabled: parse_manifest_bool_attr(element, "enabled", ManifestParseError::InvalidEnabled)?,
        permission: parse_manifest_optional_permission(element, "permission"),
        intent_filters: parse_manifest_intent_filters(element)?,
    })
}

fn parse_receiver(
    element: &AxmlElement,
    package_name: &str,
) -> Result<ReceiverDeclaration, ManifestParseError> {
    let (name, class_name) = manifest_component_identity(element, package_name)?;
    Ok(ReceiverDeclaration {
        name,
        class_name,
        exported: parse_manifest_bool_attr(element, "exported", ManifestParseError::InvalidExported)?,
        enabled: parse_manifest_bool_attr(element, "enabled", ManifestParseError::InvalidEnabled)?,
        permission: parse_manifest_optional_permission(element, "permission"),
        intent_filters: parse_manifest_intent_filters(element)?,
    })
}

fn parse_provider(
    element: &AxmlElement,
    package_name: &str,
) -> Result<ProviderDeclaration, ManifestParseError> {
    let (name, class_name) = manifest_component_identity(element, package_name)?;
    Ok(ProviderDeclaration {
        name,
        class_name,
        exported: parse_manifest_bool_attr(element, "exported", ManifestParseError::InvalidExported)?,
        enabled: parse_manifest_bool_attr(element, "enabled", ManifestParseError::InvalidEnabled)?,
        read_permission: parse_manifest_optional_permission(element, "readPermission"),
        write_permission: parse_manifest_optional_permission(element, "writePermission"),
        authorities: parse_manifest_authorities(element),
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

    fn sync_filter() -> AxmlElement {
        elem(
            "intent-filter",
            Vec::new(),
            alloc::vec![elem(
                "action",
                alloc::vec![attr_str("name", "android.intent.action.SYNC")],
                Vec::new(),
            )],
        )
    }

    fn component_manifest(children: Vec<AxmlElement>) -> AxmlDocument {
        AxmlDocument {
            root: Some(elem(
                "manifest",
                alloc::vec![attr_str("package", "org.example.components")],
                alloc::vec![elem("application", Vec::new(), children)],
            )),
        }
    }

    /// The application components a manifest declares are read.
    ///
    /// WHY this matters: a manifest that declares a service, a receiver or a
    /// provider used to be parsed as if it had declared none of them, so the
    /// platform could not answer what such an application offers.
    #[test]
    fn a_manifest_declares_its_services_receivers_and_providers() {
        let doc = component_manifest(alloc::vec![
            elem(
                "service",
                alloc::vec![
                    attr_str("name", ".SyncService"),
                    attr_bool("exported", true),
                    attr_bool("enabled", false),
                    attr_str("permission", "android.permission.INTERNET"),
                ],
                alloc::vec![sync_filter()],
            ),
            elem(
                "receiver",
                alloc::vec![
                    attr_str("name", ".BootReceiver"),
                    attr_str("permission", "android.permission.RECEIVE_BOOT_COMPLETED"),
                ],
                Vec::new(),
            ),
            elem(
                "provider",
                alloc::vec![
                    attr_str("name", ".AppProvider"),
                    attr_str("authorities", "org.example.components;org.example.alt"),
                    attr_str("readPermission", "android.permission.READ_CONTACTS"),
                    attr_str("writePermission", "android.permission.WRITE_CONTACTS"),
                ],
                Vec::new(),
            ),
        ]);

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");

        assert_eq!(manifest.services.len(), 1);
        let service = &manifest.services[0];
        assert_eq!(service.name, ".SyncService");
        assert_eq!(service.class_name, "Lorg/example/components/SyncService;");
        assert_eq!(service.exported, Some(true));
        assert_eq!(service.enabled, Some(false));
        assert_eq!(
            service.permission.as_deref(),
            Some("android.permission.INTERNET")
        );
        assert_eq!(service.intent_filters.len(), 1);
        assert_eq!(
            service.intent_filters[0].actions,
            alloc::vec!["android.intent.action.SYNC"]
        );

        assert_eq!(manifest.receivers.len(), 1);
        let receiver = &manifest.receivers[0];
        assert_eq!(receiver.name, ".BootReceiver");
        assert_eq!(
            receiver.class_name,
            "Lorg/example/components/BootReceiver;"
        );
        assert_eq!(
            receiver.permission.as_deref(),
            Some("android.permission.RECEIVE_BOOT_COMPLETED")
        );
        assert!(receiver.intent_filters.is_empty());

        assert_eq!(manifest.providers.len(), 1);
        let provider = &manifest.providers[0];
        assert_eq!(provider.name, ".AppProvider");
        assert_eq!(
            provider.class_name,
            "Lorg/example/components/AppProvider;"
        );
        assert_eq!(
            provider.read_permission.as_deref(),
            Some("android.permission.READ_CONTACTS")
        );
        assert_eq!(
            provider.write_permission.as_deref(),
            Some("android.permission.WRITE_CONTACTS")
        );
        assert_eq!(
            provider.authorities,
            alloc::vec![
                String::from("org.example.components"),
                String::from("org.example.alt"),
            ],
            "a provider that spells two authorities declares both of them"
        );
    }

    /// An activity's required permission is read from its manifest.
    ///
    /// WHY this matters: the platform must know which permission guards an
    /// activity before it lets another application start that activity.
    #[test]
    fn an_activity_permission_is_read_from_the_manifest() {
        let doc = component_manifest(alloc::vec![elem(
            "activity",
            alloc::vec![
                attr_str("name", ".ProtectedActivity"),
                attr_bool("exported", true),
                attr_str("permission", "android.permission.CAMERA"),
            ],
            Vec::new(),
        )]);

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        let activity = &manifest.activities[0];
        assert_eq!(activity.name, ".ProtectedActivity");
        assert_eq!(activity.exported, Some(true));
        assert_eq!(
            activity.permission.as_deref(),
            Some("android.permission.CAMERA")
        );
    }

    /// A component with an intent filter and no explicit flag is exported.
    ///
    /// WHY this matters: the export default is the rule the activity model
    /// already applies, and a second rule for the other component kinds
    /// would let the same manifest mean two things.
    #[test]
    fn a_component_with_intent_filters_and_no_explicit_flag_is_exported() {
        let doc = component_manifest(alloc::vec![
            elem(
                "service",
                alloc::vec![attr_str("name", ".SyncService")],
                alloc::vec![sync_filter()],
            ),
            elem(
                "receiver",
                alloc::vec![attr_str("name", ".BootReceiver")],
                alloc::vec![sync_filter()],
            ),
        ]);

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        assert!(manifest.services[0].is_exported());
        assert!(manifest.receivers[0].is_exported());
        assert_eq!(manifest.services[0].exported, None);
    }

    /// A component without an intent filter and no explicit flag is not
    /// exported.
    #[test]
    fn a_component_without_intent_filters_and_no_explicit_flag_is_not_exported() {
        let doc = component_manifest(alloc::vec![
            elem(
                "service",
                alloc::vec![attr_str("name", ".SyncService")],
                Vec::new(),
            ),
            elem(
                "receiver",
                alloc::vec![attr_str("name", ".BootReceiver")],
                Vec::new(),
            ),
            elem(
                "provider",
                alloc::vec![attr_str("name", ".AppProvider")],
                Vec::new(),
            ),
        ]);

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        assert!(!manifest.services[0].is_exported());
        assert!(!manifest.receivers[0].is_exported());
        assert!(
            !manifest.providers[0].is_exported(),
            "a provider declares no intent filter, so it is not exported either"
        );
    }

    /// An explicit export flag wins over the default.
    #[test]
    fn an_explicit_export_flag_wins_over_the_default() {
        let doc = component_manifest(alloc::vec![
            elem(
                "service",
                alloc::vec![attr_str("name", ".SyncService"), attr_bool("exported", false)],
                alloc::vec![sync_filter()],
            ),
            elem(
                "receiver",
                alloc::vec![attr_str("name", ".BootReceiver"), attr_bool("exported", true)],
                Vec::new(),
            ),
        ]);

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        assert!(!manifest.services[0].is_exported());
        assert!(manifest.receivers[0].is_exported());
    }

    /// A malformed component is refused the way a malformed activity is.
    ///
    /// WHY this matters: the activity parser refuses an entry it cannot
    /// read, and a component that was quietly dropped instead would leave
    /// the platform believing the application declared less than it does.
    #[test]
    fn a_malformed_component_entry_is_refused_like_a_malformed_activity() {
        let nameless_activity = component_manifest(alloc::vec![elem("activity", Vec::new(), Vec::new())]);
        assert_eq!(
            AndroidManifest::from_axml_document(&nameless_activity),
            Err(ManifestParseError::MissingComponentName)
        );

        let nameless_service =
            component_manifest(alloc::vec![elem("service", Vec::new(), Vec::new())]);
        assert_eq!(
            AndroidManifest::from_axml_document(&nameless_service),
            Err(ManifestParseError::MissingComponentName)
        );

        let nameless_receiver =
            component_manifest(alloc::vec![elem("receiver", Vec::new(), Vec::new())]);
        assert_eq!(
            AndroidManifest::from_axml_document(&nameless_receiver),
            Err(ManifestParseError::MissingComponentName)
        );

        let nameless_provider =
            component_manifest(alloc::vec![elem("provider", Vec::new(), Vec::new())]);
        assert_eq!(
            AndroidManifest::from_axml_document(&nameless_provider),
            Err(ManifestParseError::MissingComponentName)
        );

        let invalid_service = component_manifest(alloc::vec![elem(
            "service",
            alloc::vec![attr_str("name", ".Bad Service")],
            Vec::new(),
        )]);
        assert_eq!(
            AndroidManifest::from_axml_document(&invalid_service),
            Err(ManifestParseError::InvalidComponentName)
        );
    }

    /// A duplicate component name is refused.
    ///
    /// WHY this matters: two declarations of one class name make "what does
    /// this application declare?" unanswerable, and the activity parser
    /// already refuses that case.
    #[test]
    fn a_duplicate_component_name_is_refused() {
        let doc = component_manifest(alloc::vec![
            elem(
                "service",
                alloc::vec![attr_str("name", ".SyncService")],
                Vec::new(),
            ),
            elem(
                "service",
                alloc::vec![attr_str("name", ".SyncService")],
                Vec::new(),
            ),
        ]);
        assert_eq!(
            AndroidManifest::from_axml_document(&doc),
            Err(ManifestParseError::DuplicateComponent)
        );

        let receivers = component_manifest(alloc::vec![
            elem(
                "receiver",
                alloc::vec![attr_str("name", ".BootReceiver")],
                Vec::new(),
            ),
            elem(
                "receiver",
                alloc::vec![attr_str("name", ".BootReceiver")],
                Vec::new(),
            ),
        ]);
        assert_eq!(
            AndroidManifest::from_axml_document(&receivers),
            Err(ManifestParseError::DuplicateComponent)
        );

        let providers = component_manifest(alloc::vec![
            elem(
                "provider",
                alloc::vec![attr_str("name", ".AppProvider")],
                Vec::new(),
            ),
            elem(
                "provider",
                alloc::vec![attr_str("name", ".AppProvider")],
                Vec::new(),
            ),
        ]);
        assert_eq!(
            AndroidManifest::from_axml_document(&providers),
            Err(ManifestParseError::DuplicateComponent)
        );
    }

    /// The declared components are reported and can be found by class name.
    ///
    /// WHY this matters: the platform has to be able to answer what an
    /// application declares, and to answer it for a class name a host
    /// holds in any of the three spellings.
    #[test]
    fn declared_components_are_reported_and_found_by_class_name() {
        let doc = component_manifest(alloc::vec![
            elem(
                "service",
                alloc::vec![attr_str("name", ".SyncService")],
                alloc::vec![sync_filter()],
            ),
            elem(
                "receiver",
                alloc::vec![attr_str("name", ".BootReceiver")],
                Vec::new(),
            ),
            elem(
                "provider",
                alloc::vec![attr_str("name", ".AppProvider")],
                Vec::new(),
            ),
        ]);

        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        let components = manifest.declared_components();
        assert_eq!(components.len(), 3);
        assert!(!components.is_empty());

        assert!(matches!(
            components.find(".SyncService"),
            Some(DeclaredComponent::Service(_))
        ));
        assert!(matches!(
            components.find("org.example.components.BootReceiver"),
            Some(DeclaredComponent::Receiver(_))
        ));
        assert!(matches!(
            components.find("Lorg/example/components/AppProvider;"),
            Some(DeclaredComponent::Provider(_))
        ));
        assert!(components.find("org.example.components.Missing").is_none());
    }

    /// A manifest that declares no components reports none.
    #[test]
    fn a_manifest_that_declares_no_components_reports_none() {
        let doc = component_manifest(Vec::new());
        let manifest = AndroidManifest::from_axml_document(&doc).expect("manifest parses");
        let components = manifest.declared_components();
        assert!(components.is_empty());
        assert_eq!(components.len(), 0);
        assert!(components.find(".SyncService").is_none());
    }
}
