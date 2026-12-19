// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android Java Native Interface (JNI) Environment & Bridge
//!
//! Provides a safe `#![no_std]` Rust implementation of standard JNI functions
//! allowing DEX bytecode and native C/C++ libraries (`.so`) to call each other
//! across bounded, verified capability boundaries.
//!
//! Complies with standard Android JNI specification:
//! - `JNIEnv`: Thread-local JNI interface table.
//! - `JavaVM`: Process-wide virtual machine handle.
//! - Method / Field resolution: `FindClass`, `GetMethodID`, `GetStaticMethodID`, `GetFieldID`.
//! - Invocations: `CallObjectMethod`, `CallIntMethod`, `CallVoidMethod`.
//! - String & Array memory management: `NewStringUTF`, `GetStringUTFChars`.
//! - Reference management: `PushLocalFrame`, `PopLocalFrame`, `NewGlobalRef`, `DeleteLocalRef`, `DeleteGlobalRef`.
//! - 64-bit field access: `GetLongField`, `SetLongField` for native pointer handles.
//! - Native method registration: `RegisterNatives`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const JNI_VERSION_1_6: u32 = 0x00010006;
pub const JNI_OK: i32 = 0;
pub const JNI_ERR: i32 = -1;

/// Maximum element count permitted in a single JNI object array allocation.
pub const MAX_JNI_ARRAY_LENGTH: usize = 1_048_576;
/// Maximum nested local reference frame depth.
pub const MAX_LOCAL_FRAME_DEPTH: usize = 256;
/// Maximum capacity for a single JNI local reference frame.
pub const MAX_LOCAL_FRAME_CAPACITY: usize = 4096;

/// Managed object ids are allocated from `1..=OBJ_ID_CEILING`.
const OBJ_ID_CEILING: u32 = 0x7FFF_FFFF;
/// Reference handles are allocated from `REF_HANDLE_BASE..=u32::MAX`, a namespace
/// disjoint from managed object ids. This is what makes a stale object id unable
/// to alias a live reference handle (and a stale handle unable to alias an
/// object): the two are looked up in different tables and can never collide.
const REF_HANDLE_BASE: u32 = 0x8000_0000;

/// JNI reference type categorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JniRefType {
    InvalidRefType = 0,
    LocalRefType = 1,
    GlobalRefType = 2,
    WeakGlobalRefType = 3,
}

/// The kind of a JNI reference handle held in the reference handle table.
///
/// This is distinct from [`JniRefType`]: a handle always has one of these three
/// kinds while it is live, and [`JniEnv::get_object_ref_type`] projects a handle
/// (plus its referent's liveness) onto the four-value JNI `GetObjectRefType`
/// result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JniRefKind {
    Local,
    Global,
    WeakGlobal,
}

/// One entry in the JNI reference handle table.
///
/// A managed object id is the identity of an object in the object graph and the
/// GC; a reference handle is the JNI-facing token a caller holds. The two are
/// drawn from disjoint numeric namespaces (see [`OBJ_ID_CEILING`] and
/// [`REF_HANDLE_BASE`]) so a stale object id can never be mistaken for a live
/// reference handle and vice versa.
#[derive(Debug, Clone, Copy)]
struct JniRefEntry {
    kind: JniRefKind,
    /// Managed object id this handle refers to. `0` means no referent.
    referent: u32,
    /// Index into `local_frames` of the frame that owns this local handle.
    /// Meaningful only for [`JniRefKind::Local`]; global handles survive every
    /// frame pop, so their frame index is never consulted.
    frame: u32,
}

/// A local reference frame pushed onto the JNI frame stack.
#[derive(Debug, Clone)]
pub struct LocalFrame {
    pub capacity: usize,
    pub refs: Vec<u32>,
}

/// A native method descriptor registered via `RegisterNatives`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JNINativeMethod {
    pub name: String,
    pub signature: String,
    pub fn_ptr: u64,
}

/// A registered class metadata in the JNI environment.
#[derive(Debug, Clone)]
pub struct JniClass {
    pub id: u32,
    pub name: String,
    pub methods: BTreeMap<String, u32>,
    pub static_methods: BTreeMap<String, u32>,
    pub fields: BTreeMap<String, u32>,
    pub registered_natives: Vec<JNINativeMethod>,
}

/// Bounded JNI string or object allocated in the JNI frame.
#[derive(Debug, Clone)]
pub struct JniObject {
    pub id: u32,
    pub class_id: u32,
    pub string_val: Option<String>,
    pub int_fields: BTreeMap<u32, i32>,
    pub long_fields: BTreeMap<u32, i64>,
    pub object_fields: BTreeMap<u32, u32>,
    pub array_elements: Option<Vec<u32>>,
}

/// Thread-local JNI execution environment (`JNIEnv`).
///
/// Reference handles and managed object ids are separate namespaces. JNI-facing
/// operations (`NewStringUTF`, `NewGlobalRef`, field/string/array access, ...)
/// take and return *reference handles*; every one of them resolves and validates
/// its handle through [`JniEnv::refs`] before touching the referent, so a
/// deleted, popped or cleared reference is rejected instead of silently reaching
/// an object that may still exist. The object graph (`object_fields`,
/// `array_elements`), the GC root sets (VM registers, static fields) and the
/// garbage collector work in *managed object ids*.
pub struct JniEnv {
    pub version: u32,
    classes: BTreeMap<u32, JniClass>,
    class_name_map: BTreeMap<String, u32>,
    objects: BTreeMap<u32, JniObject>,
    local_frames: Vec<LocalFrame>,
    /// The JNI reference handle table: every live local, global and weak-global
    /// reference this environment has handed out. Deleting or popping a
    /// reference removes its entry, which is what invalidates the handle.
    refs: BTreeMap<u32, JniRefEntry>,
    next_class_id: u32,
    next_method_id: u32,
    next_field_id: u32,
    next_object_id: u32,
    next_ref_handle: u32,
    pub native_calls_executed: u64,
    pub pending_exception: Option<u32>,
    vm_registers: Vec<u32>,
    static_fields: Vec<(u16, u32)>,
}

impl JniEnv {
    /// Creates a fresh JNIEnv initialized with standard core classes and pre-registered symbols.
    pub fn new() -> Self {
        let mut env = Self {
            version: JNI_VERSION_1_6,
            classes: BTreeMap::new(),
            class_name_map: BTreeMap::new(),
            objects: BTreeMap::new(),
            local_frames: alloc::vec![LocalFrame {
                capacity: 512,
                refs: Vec::new(),
            }],
            refs: BTreeMap::new(),
            next_class_id: 1,
            next_method_id: 1,
            next_field_id: 1,
            next_object_id: 1,
            next_ref_handle: REF_HANDLE_BASE,
            native_calls_executed: 0,
            pending_exception: None,
            vm_registers: Vec::new(),
            static_fields: Vec::new(),
        };

        // Pre-register standard core classes and their members
        let obj_cls = env.register_class("java/lang/Object");
        let _ = env.register_method(obj_cls, "<init>", "()V");

        let str_cls = env.register_class("java/lang/String");
        let _ = env.register_method(str_cls, "<init>", "()V");
        let _ = env.register_method(str_cls, "<init>", "([B)V");
        let _ = env.register_field(str_cls, "value", "[C");

        env.register_class("java/lang/Class");
        env.register_class("android/app/Activity");
        env.register_class("android/content/Context");

        // Pre-register Android graphics objects with 64-bit native pointer fields
        let path_cls = env.register_class("android/graphics/Path");
        let _ = env.register_field(path_cls, "mNativePath", "J");
        let _ = env.register_method(path_cls, "<init>", "()V");

        let paint_cls = env.register_class("android/graphics/Paint");
        let _ = env.register_field(paint_cls, "mNativePaint", "J");
        let _ = env.register_method(paint_cls, "<init>", "()V");

        let bmp_cls = env.register_class("android/graphics/Bitmap");
        let _ = env.register_field(bmp_cls, "mNativeBitmap", "J");

        let canvas_cls = env.register_class("android/graphics/Canvas");
        let _ = env.register_field(canvas_cls, "mNativeCanvas", "J");

        let view_cls = env.register_class("android/view/View");
        let _ = env.register_field(view_cls, "mNativeView", "J");

        env
    }

    /// Registers a class in the JNI runtime and returns its unique class ID.
    pub fn register_class(&mut self, name: &str) -> u32 {
        if let Some(id) = self.class_name_map.get(name) {
            return *id;
        }

        let id = self.next_class_id;
        self.next_class_id += 1;

        let cls = JniClass {
            id,
            name: String::from(name),
            methods: BTreeMap::new(),
            static_methods: BTreeMap::new(),
            fields: BTreeMap::new(),
            registered_natives: Vec::new(),
        };

        self.class_name_map.insert(String::from(name), id);
        self.classes.insert(id, cls);
        id
    }

    /// Registers an instance field for a class, returning the field ID.
    pub fn register_field(&mut self, class_id: u32, name: &str, sig: &str) -> Result<u32, i32> {
        let cls = self.classes.get_mut(&class_id).ok_or(JNI_ERR)?;
        let key = format!("{}:{}", name, sig);
        if let Some(id) = cls.fields.get(&key) {
            return Ok(*id);
        }
        let id = self.next_field_id;
        self.next_field_id = self.next_field_id.checked_add(1).ok_or(JNI_ERR)?;
        cls.fields.insert(key, id);
        Ok(id)
    }

    /// Registers an instance method for a class, returning the method ID.
    pub fn register_method(&mut self, class_id: u32, name: &str, sig: &str) -> Result<u32, i32> {
        let cls = self.classes.get_mut(&class_id).ok_or(JNI_ERR)?;
        let key = format!("{}:{}", name, sig);
        if let Some(id) = cls.methods.get(&key) {
            return Ok(*id);
        }
        let id = self.next_method_id;
        self.next_method_id = self.next_method_id.checked_add(1).ok_or(JNI_ERR)?;
        cls.methods.insert(key, id);
        Ok(id)
    }

    /// Registers a static method for a class, returning the method ID.
    pub fn register_static_method(&mut self, class_id: u32, name: &str, sig: &str) -> Result<u32, i32> {
        let cls = self.classes.get_mut(&class_id).ok_or(JNI_ERR)?;
        let key = format!("{}:{}", name, sig);
        if let Some(id) = cls.static_methods.get(&key) {
            return Ok(*id);
        }
        let id = self.next_method_id;
        self.next_method_id = self.next_method_id.checked_add(1).ok_or(JNI_ERR)?;
        cls.static_methods.insert(key, id);
        Ok(id)
    }

    /// Checks if a class name corresponds to a standard core Java or Android framework class.
    pub fn is_known_framework_class(name: &str) -> bool {
        matches!(
            name,
            "java/lang/Object"
                | "java/lang/Class"
                | "java/lang/String"
                | "java/lang/StringBuilder"
                | "java/lang/StringBuffer"
                | "java/lang/Integer"
                | "java/lang/Long"
                | "java/lang/Boolean"
                | "java/lang/Byte"
                | "java/lang/Short"
                | "java/lang/Float"
                | "java/lang/Double"
                | "java/lang/Character"
                | "java/lang/Void"
                | "java/lang/Throwable"
                | "java/lang/Exception"
                | "java/lang/RuntimeException"
                | "java/lang/NullPointerException"
                | "java/lang/ArrayIndexOutOfBoundsException"
                | "java/lang/IndexOutOfBoundsException"
                | "java/lang/ClassCastException"
                | "java/lang/IllegalStateException"
                | "java/lang/IllegalArgumentException"
                | "java/lang/IllegalMonitorStateException"
                | "java/lang/NoSuchMethodError"
                | "java/lang/NoSuchFieldError"
                | "java/lang/NoClassDefFoundError"
                | "java/lang/ClassNotFoundException"
                | "java/lang/System"
                | "java/lang/Math"
                | "java/lang/Thread"
                | "java/lang/Runnable"
                | "java/util/ArrayList"
                | "java/util/HashMap"
                | "java/util/List"
                | "java/util/Map"
                | "java/util/Iterator"
                | "java/io/File"
                | "java/io/InputStream"
                | "java/io/OutputStream"
                | "java/io/Serializable"
                | "java/lang/Cloneable"
                | "android/os/Bundle"
                | "android/os/Parcel"
                | "android/os/Parcelable"
                | "android/os/IBinder"
                | "android/os/Binder"
                | "android/os/Looper"
                | "android/os/Handler"
                | "android/content/Intent"
                | "android/content/Context"
                | "android/content/SharedPreferences"
                | "android/content/SharedPreferences$Editor"
                | "android/app/Activity"
                | "android/app/Application"
                | "android/view/View"
                | "android/view/ViewGroup"
                | "android/view/MotionEvent"
                | "android/graphics/Bitmap"
                | "android/graphics/Canvas"
                | "android/graphics/Paint"
                | "android/graphics/Path"
                | "android/graphics/Rect"
        )
    }

    /// JNI `FindClass(const char* name)`.
    /// Fails closed with NoClassDefFoundError if the class is not registered and not a recognized framework class.
    pub fn find_class(&mut self, name: &str) -> Option<u32> {
        if let Some(&id) = self.class_name_map.get(name) {
            return Some(id);
        }
        if Self::is_known_framework_class(name) {
            return Some(self.register_class(name));
        }
        self.throw_new("java/lang/NoClassDefFoundError", &format!("Class {} not found in classpath", name));
        None
    }

    /// JNI `GetMethodID(jclass clazz, const char* name, const char* sig)`.
    /// Fails closed with NoSuchMethodError if the method is not registered.
    pub fn get_method_id(&mut self, class_id: u32, name: &str, sig: &str) -> Option<u32> {
        let cls = self.classes.get(&class_id)?;
        let key = format!("{}:{}", name, sig);
        if let Some(id) = cls.methods.get(&key) {
            return Some(*id);
        }
        let cls_name = cls.name.clone();
        self.throw_new("java/lang/NoSuchMethodError", &format!("Method {}:{} not found on {}", name, sig, cls_name));
        None
    }

    /// JNI `GetStaticMethodID(jclass clazz, const char* name, const char* sig)`.
    /// Fails closed with NoSuchMethodError if the method is not registered.
    pub fn get_static_method_id(&mut self, class_id: u32, name: &str, sig: &str) -> Option<u32> {
        let cls = self.classes.get(&class_id)?;
        let key = format!("{}:{}", name, sig);
        if let Some(id) = cls.static_methods.get(&key) {
            return Some(*id);
        }
        let cls_name = cls.name.clone();
        self.throw_new("java/lang/NoSuchMethodError", &format!("Static method {}:{} not found on {}", name, sig, cls_name));
        None
    }

    /// JNI `GetFieldID(jclass clazz, const char* name, const char* sig)`.
    /// Fails closed with NoSuchFieldError if the field is not registered.
    pub fn get_field_id(&mut self, class_id: u32, name: &str, sig: &str) -> Option<u32> {
        let cls = self.classes.get(&class_id)?;
        let key = format!("{}:{}", name, sig);
        if let Some(id) = cls.fields.get(&key) {
            return Some(*id);
        }
        let cls_name = cls.name.clone();
        self.throw_new("java/lang/NoSuchFieldError", &format!("Field {}:{} not found on {}", name, sig, cls_name));
        None
    }

    /// JNI `RegisterNatives(jclass clazz, const JNINativeMethod* methods, jint nMethods)`
    pub fn register_natives(&mut self, class_id: u32, methods: &[JNINativeMethod]) -> i32 {
        let Some(cls) = self.classes.get_mut(&class_id) else {
            return JNI_ERR;
        };

        if methods.iter().any(|m| m.name.is_empty() || m.signature.is_empty() || m.fn_ptr == 0) {
            return JNI_ERR;
        }
        for m in methods {
            if let Some(existing) = cls.registered_natives.iter_mut()
                .find(|entry| entry.name == m.name && entry.signature == m.signature)
            {
                *existing = m.clone();
            } else {
                cls.registered_natives.push(m.clone());
            }
        }

        JNI_OK
    }

    /// Tracks a newly allocated object in the active local frame.
    fn reserve_local_ref(&mut self) -> bool {
        let Some(frame) = self.local_frames.last_mut() else { return false; };
        // JNI guarantees a minimum capacity, but permits growth up to the
        // runtime ceiling. Reserve before allocating an object.
        frame.refs.len() < MAX_LOCAL_FRAME_CAPACITY && frame.refs.try_reserve(1).is_ok()
    }

    fn track_local_ref(&mut self, obj_id: u32) {
        if let Some(frame) = self.local_frames.last_mut() {
            frame.refs.push(obj_id);
        }
    }

    /// Allocates a reference handle of the given kind in the handle table.
    ///
    /// Handle values are drawn from a namespace disjoint from managed object ids,
    /// so a handle can never numerically alias an object id. Returns `None` when
    /// the handle namespace is exhausted.
    fn alloc_ref_handle(&mut self, kind: JniRefKind, referent: u32, frame: u32) -> Option<u32> {
        if self.next_ref_handle == u32::MAX {
            return None;
        }
        let handle = self.next_ref_handle;
        self.next_ref_handle = self.next_ref_handle.checked_add(1)?;
        self.refs.insert(handle, JniRefEntry { kind, referent, frame });
        Some(handle)
    }

    /// Allocates a local reference handle for `obj_id` in the active frame and
    /// roots the object there. Returns `0` when the frame has no capacity or the
    /// handle namespace is exhausted.
    fn alloc_local_ref(&mut self, obj_id: u32) -> u32 {
        if !self.reserve_local_ref() {
            return 0;
        }
        let frame = (self.local_frames.len() - 1) as u32;
        match self.alloc_ref_handle(JniRefKind::Local, obj_id, frame) {
            Some(handle) => {
                self.track_local_ref(obj_id);
                handle
            }
            None => 0,
        }
    }

    /// Resolves a live reference handle to its managed object id.
    ///
    /// Returns `None` for `0`, for values that are not live handles in the
    /// handle table, and for handles whose referent is no longer a managed
    /// object (a cleared weak reference). This is the single validation gate
    /// every JNI-facing object operation passes through before touching a
    /// referent.
    fn resolve_ref(&self, handle: u32) -> Option<u32> {
        if handle == 0 {
            return None;
        }
        let entry = self.refs.get(&handle)?;
        if !self.objects.contains_key(&entry.referent) {
            return None;
        }
        Some(entry.referent)
    }

    /// Resolves a value accepted as an object reference argument (a field or
    /// array element value): `0` stays null, a live handle resolves to its
    /// managed object id, and anything else is rejected as `None`.
    fn resolve_ref_value(&self, value: u32) -> Option<u32> {
        if value == 0 {
            Some(0)
        } else {
            self.resolve_ref(value)
        }
    }

    /// JNI `EnsureLocalCapacity(jint capacity)`
    pub fn ensure_local_capacity(&mut self, capacity: usize) -> i32 {
        if capacity > MAX_LOCAL_FRAME_CAPACITY {
            return JNI_ERR;
        }
        let Some(frame) = self.local_frames.last_mut() else { return JNI_ERR; };
        let Some(required) = frame.refs.len().checked_add(capacity) else { return JNI_ERR; };
        if required > MAX_LOCAL_FRAME_CAPACITY || frame.refs.try_reserve(capacity).is_err() {
            return JNI_ERR;
        }
        frame.capacity = frame.capacity.max(required);
        JNI_OK
    }

    /// Sets active VM virtual registers as external GC roots.
    ///
    /// The values are managed object ids (the identity of the rooted object),
    /// not JNI reference handles: a register points at an object the way an
    /// `Object*` field does, and must stay valid for as long as the register
    /// holds it, independent of any local frame.
    pub fn set_vm_registers(&mut self, regs: &[u32]) {
        self.vm_registers = regs.to_vec();
    }

    /// Sets active VM static fields as external GC roots.
    ///
    /// As with [`JniEnv::set_vm_registers`], the values are managed object ids.
    pub fn set_static_fields(&mut self, fields: &[(u16, u32)]) {
        self.static_fields = fields.to_vec();
    }

    /// JNI `PushLocalFrame(jint capacity)`
    pub fn push_local_frame(&mut self, capacity: usize) -> i32 {
        if self.local_frames.len() >= MAX_LOCAL_FRAME_DEPTH || capacity > MAX_LOCAL_FRAME_CAPACITY {
            return JNI_ERR;
        }
        let mut refs = Vec::new();
        if refs.try_reserve_exact(capacity).is_err() || self.local_frames.try_reserve(1).is_err() {
            return JNI_ERR;
        }
        self.local_frames.push(LocalFrame { capacity, refs });
        JNI_OK
    }

    /// JNI `PopLocalFrame(jobject result)`
    /// Pops the active frame and releases the local reference handles created
    /// within it. A non-null `result` must be a live local handle owned by the
    /// frame being popped; it is promoted to the parent frame (its handle is
    /// re-owned there and the object re-rooted) and returned. Every other local
    /// handle of the popped frame is invalidated. Global handles are untouched
    /// and survive the pop. Does not immediately destroy heap objects;
    /// reachability determines lifecycle.
    ///
    /// Fails closed: if `result` is neither null nor a live local handle of the
    /// frame being popped, nothing is popped and `0` is returned.
    pub fn pop_local_frame(&mut self, result: u32) -> u32 {
        let popped_index = (self.local_frames.len() - 1) as u32;
        if result != 0 {
            let promotable = matches!(
                self.refs.get(&result),
                Some(entry) if entry.kind == JniRefKind::Local && entry.frame == popped_index
            );
            if !promotable {
                return 0;
            }
        }
        if self.local_frames.len() > 1 {
            self.local_frames.pop();
            // Invalidate every local handle owned by the popped frame, except the
            // promoted result handle, which is re-owned to the parent below.
            self.refs.retain(|&handle, entry| {
                !(entry.kind == JniRefKind::Local && entry.frame == popped_index && handle != result)
            });
            if result != 0 {
                // Promote the result handle to the parent frame: re-own it and
                // re-root its referent so it stays a GC root after the pop.
                let parent_index = (self.local_frames.len() - 1) as u32;
                if let Some(entry) = self.refs.get_mut(&result) {
                    entry.frame = parent_index;
                    let referent = entry.referent;
                    if let Some(frame) = self.local_frames.last_mut() {
                        frame.refs.push(referent);
                    }
                }
            }
        }
        // With only the bottom frame there is nothing to pop; a valid result
        // handle already lives in that frame and is returned as-is.
        if result == 0 { 0 } else { result }
    }

    /// JNI `DeleteLocalRef(jobject obj)`
    /// Invalidates the local reference handle and unroots its referent from the
    /// frame that owns it. The handle is rejected by every subsequent operation.
    pub fn delete_local_ref(&mut self, handle: u32) {
        let Some(entry) = self.refs.get(&handle) else { return; };
        if entry.kind != JniRefKind::Local {
            return;
        }
        let frame_index = entry.frame as usize;
        let referent = entry.referent;
        self.refs.remove(&handle);
        if let Some(frame) = self.local_frames.get_mut(frame_index) {
            if let Some(pos) = frame.refs.iter().position(|&x| x == referent) {
                frame.refs.remove(pos);
            }
        }
    }

    /// JNI `NewGlobalRef(jobject lobj)`
    /// Creates a global reference from a valid *local* reference handle and
    /// returns a distinct global handle. The returned handle is independent of
    /// the local frame: it survives every frame pop until deleted. Any argument
    /// that is not a live local reference handle (including a raw object id or a
    /// global/weak handle) is rejected with `0`.
    pub fn new_global_ref(&mut self, local_ref: u32) -> u32 {
        let entry = match self.refs.get(&local_ref) {
            Some(entry) if entry.kind == JniRefKind::Local => *entry,
            _ => return 0,
        };
        if !self.objects.contains_key(&entry.referent) {
            return 0;
        }
        self.alloc_ref_handle(JniRefKind::Global, entry.referent, 0).unwrap_or(0)
    }

    /// JNI `DeleteGlobalRef(jobject gref)`
    /// Invalidates the global reference handle. The handle is rejected by every
    /// subsequent operation; the object itself lives or dies by reachability.
    pub fn delete_global_ref(&mut self, handle: u32) {
        let is_global = matches!(self.refs.get(&handle), Some(e) if e.kind == JniRefKind::Global);
        if is_global {
            self.refs.remove(&handle);
        }
    }

    /// JNI `NewWeakGlobalRef(jobject obj)`
    /// Creates a weak global reference from a valid *local* reference handle and
    /// returns a distinct weak-global handle. A weak handle is not a GC root:
    /// once the referent is collected the handle resolves to null and reports
    /// [`JniRefType::InvalidRefType`]. Any argument that is not a live local
    /// reference handle is rejected with `0`.
    pub fn new_weak_global_ref(&mut self, local_ref: u32) -> u32 {
        let entry = match self.refs.get(&local_ref) {
            Some(entry) if entry.kind == JniRefKind::Local => *entry,
            _ => return 0,
        };
        if !self.objects.contains_key(&entry.referent) {
            return 0;
        }
        self.alloc_ref_handle(JniRefKind::WeakGlobal, entry.referent, 0).unwrap_or(0)
    }

    /// JNI `DeleteWeakGlobalRef(jweak wref)`
    /// Invalidates the weak global reference handle.
    pub fn delete_weak_global_ref(&mut self, handle: u32) {
        let is_weak = matches!(self.refs.get(&handle), Some(e) if e.kind == JniRefKind::WeakGlobal);
        if is_weak {
            self.refs.remove(&handle);
        }
    }

    /// Resolves a weak global reference handle to its managed object id.
    /// Returns `0` when the handle is not a live weak-global handle or the
    /// referent has been collected (a cleared weak reference resolves to null,
    /// never to the object it used to point at).
    pub fn resolve_weak_global_ref(&self, weak_ref: u32) -> u32 {
        match self.refs.get(&weak_ref) {
            Some(entry) if entry.kind == JniRefKind::WeakGlobal => {
                if self.objects.contains_key(&entry.referent) {
                    entry.referent
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    /// JNI `IsSameObject(jobject ref1, jobject ref2)`
    ///
    /// Compares two reference handles (or null) by referent. A live handle
    /// resolves to its managed object id; a weak-global handle whose referent
    /// has been collected resolves to null; null resolves to null; anything
    /// that is not a live handle resolves to nothing and compares unequal to
    /// everything except another unresolvable value.
    pub fn is_same_object(&self, ref1: u32, ref2: u32) -> bool {
        let resolve = |r: u32| -> Option<u32> {
            if r == 0 {
                return Some(0);
            }
            match self.refs.get(&r) {
                Some(entry) if self.objects.contains_key(&entry.referent) => Some(entry.referent),
                // A live weak-global handle whose referent was collected is a
                // cleared reference: it denotes null.
                Some(entry) if entry.kind == JniRefKind::WeakGlobal => Some(0),
                _ => None,
            }
        };
        match (resolve(ref1), resolve(ref2)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// JNI `GetObjectRefType(jobject obj)`
    ///
    /// Reports the kind of a live reference handle. A deleted, popped or
    /// unknown handle reports [`JniRefType::InvalidRefType`], as does a
    /// weak-global handle whose referent has been collected.
    pub fn get_object_ref_type(&self, handle: u32) -> JniRefType {
        match self.refs.get(&handle) {
            Some(entry) => match entry.kind {
                JniRefKind::Local => JniRefType::LocalRefType,
                JniRefKind::Global => JniRefType::GlobalRefType,
                JniRefKind::WeakGlobal => {
                    if self.objects.contains_key(&entry.referent) {
                        JniRefType::WeakGlobalRefType
                    } else {
                        JniRefType::InvalidRefType
                    }
                }
            },
            None => JniRefType::InvalidRefType,
        }
    }

    /// Determines if a managed object is reachable from the JNI GC root set
    /// (local frames, live global reference handles, VM registers, static
    /// fields, or transitively via object fields and array elements).
    ///
    /// `target_id` is a managed object id, not a reference handle. Weak-global
    /// handles are deliberately not roots: a weak reference never keeps its
    /// referent alive.
    pub fn is_reachable(&self, target_id: u32) -> bool {
        if target_id == 0 || !self.objects.contains_key(&target_id) {
            return false;
        }
        let mut visited = BTreeSet::new();
        let mut queue = Vec::new();

        for entry in self.refs.values() {
            if entry.kind == JniRefKind::Global {
                let g = entry.referent;
                if g != 0 && self.objects.contains_key(&g) && visited.insert(g) {
                    queue.push(g);
                }
            }
        }
        for frame in &self.local_frames {
            for &l in &frame.refs {
                if l != 0 && visited.insert(l) {
                    queue.push(l);
                }
            }
        }
        for &r in &self.vm_registers {
            if r != 0 && visited.insert(r) {
                queue.push(r);
            }
        }
        for &(_, val) in &self.static_fields {
            if val != 0 && visited.insert(val) {
                queue.push(val);
            }
        }

        while let Some(curr) = queue.pop() {
            if curr == target_id {
                return true;
            }
            if let Some(obj) = self.objects.get(&curr) {
                for &child in obj.object_fields.values() {
                    if child != 0 && visited.insert(child) {
                        queue.push(child);
                    }
                }
                if let Some(ref elems) = obj.array_elements {
                    for &elem in elems {
                        if elem != 0 && visited.insert(elem) {
                            queue.push(elem);
                        }
                    }
                }
            }
        }
        false
    }

    /// Reclaims managed objects that are no longer reachable from any JNI GC root.
    ///
    /// Roots are local frames, the referents of live global reference handles,
    /// VM registers and static fields. Weak-global handles are not roots; after
    /// the sweep, a weak handle whose referent was collected is cleared and
    /// resolves to null (its table entry is retained so [`JniEnv::is_same_object`]
    /// and [`JniEnv::get_object_ref_type`] can report the cleared state).
    pub fn collect_garbage(&mut self) -> usize {
        let mut reachable = BTreeSet::new();
        let mut queue = Vec::new();

        for entry in self.refs.values() {
            if entry.kind == JniRefKind::Global {
                let g = entry.referent;
                if g != 0 && self.objects.contains_key(&g) && reachable.insert(g) {
                    queue.push(g);
                }
            }
        }
        for frame in &self.local_frames {
            for &l in &frame.refs {
                if l != 0 && self.objects.contains_key(&l) && reachable.insert(l) {
                    queue.push(l);
                }
            }
        }
        for &r in &self.vm_registers {
            if r != 0 && self.objects.contains_key(&r) && reachable.insert(r) {
                queue.push(r);
            }
        }
        for &(_, val) in &self.static_fields {
            if val != 0 && self.objects.contains_key(&val) && reachable.insert(val) {
                queue.push(val);
            }
        }

        while let Some(curr) = queue.pop() {
            if let Some(obj) = self.objects.get(&curr) {
                for &child in obj.object_fields.values() {
                    if child != 0 && self.objects.contains_key(&child) && reachable.insert(child) {
                        queue.push(child);
                    }
                }
                if let Some(ref elems) = obj.array_elements {
                    for &elem in elems {
                        if elem != 0 && self.objects.contains_key(&elem) && reachable.insert(elem) {
                            queue.push(elem);
                        }
                    }
                }
            }
        }

        let before_count = self.objects.len();
        self.objects.retain(|id, _| reachable.contains(id));
        before_count.saturating_sub(self.objects.len())
    }

    /// JNI `NewStringUTF(const char* bytes)`
    ///
    /// Returns a local reference handle to the new string object.
    pub fn new_string_utf(&mut self, s: &str) -> u32 {
        if !self.reserve_local_ref() { return 0; }
        if self.next_object_id > OBJ_ID_CEILING { return 0; }
        let Some(next) = self.next_object_id.checked_add(1) else { return 0; };
        let str_class = self.register_class("java/lang/String");
        let id = self.next_object_id;
        self.next_object_id = next;

        let obj = JniObject {
            id,
            class_id: str_class,
            string_val: Some(String::from(s)),
            int_fields: BTreeMap::new(),
            long_fields: BTreeMap::new(),
            object_fields: BTreeMap::new(),
            array_elements: None,
        };

        self.objects.insert(id, obj);
        self.alloc_local_ref(id)
    }

    /// JNI `GetStringUTFChars(jstring str, jboolean* isCopy)`
    ///
    /// Resolves and validates the string reference handle before reading. A
    /// deleted, popped or unknown handle is rejected with `None` even if the
    /// underlying object still exists.
    pub fn get_string_utf_chars(&self, str_ref: u32) -> Option<&str> {
        let obj_id = self.resolve_ref(str_ref)?;
        let obj = self.objects.get(&obj_id)?;
        obj.string_val.as_deref()
    }

    /// JNI `GetStringLength(jstring str)`
    pub fn get_string_length(&self, str_ref: u32) -> usize {
        self.get_string_utf_chars(str_ref)
            .map(|s| s.encode_utf16().count())
            .unwrap_or(0)
    }

    /// JNI `GetStringUTFLength(jstring str)`
    pub fn get_string_utf_length(&self, str_ref: u32) -> usize {
        self.get_string_utf_chars(str_ref)
            .map(|s| s.encode_utf16().map(|unit| match unit {
                1..=0x7f => 1usize,
                0..=0x7ff => 2,
                _ => 3,
            }).sum())
            .unwrap_or(0)
    }

    /// Copy the JNI byte representation into a caller-owned buffer, including
    /// its terminating NUL. Managed Rust strings remain ordinary UTF-8.
    pub fn copy_modified_utf8(&self, str_ref: u32, out: &mut [u8]) -> Option<usize> {
        let source = self.get_string_utf_chars(str_ref)?;
        let length = self.get_string_utf_length(str_ref);
        if out.len() <= length { return None; }
        let mut offset = 0;
        for unit in source.encode_utf16() {
            match unit {
                1..=0x7f => {
                    out[offset] = unit as u8;
                    offset += 1;
                }
                0..=0x7ff => {
                    out[offset] = 0xc0 | (unit >> 6) as u8;
                    out[offset + 1] = 0x80 | (unit & 0x3f) as u8;
                    offset += 2;
                }
                _ => {
                    out[offset] = 0xe0 | (unit >> 12) as u8;
                    out[offset + 1] = 0x80 | ((unit >> 6) & 0x3f) as u8;
                    out[offset + 2] = 0x80 | (unit & 0x3f) as u8;
                    offset += 3;
                }
            }
        }
        out[offset] = 0;
        Some(offset)
    }

    /// JNI `ReleaseStringUTFChars(jstring str, const char* chars)`
    pub fn release_string_utf_chars(&self, _str_ref: u32, _chars: &str) {
        // No-op for managed string references
    }

    /// JNI `GetIntField(jobject obj, jfieldID fieldID)`
    ///
    /// The object argument is a reference handle; an invalid handle reads as the
    /// JNI default (`0`) without touching any object.
    pub fn get_int_field(&self, obj_ref: u32, field_id: u32) -> i32 {
        let Some(obj_id) = self.resolve_ref(obj_ref) else { return 0; };
        self.objects.get(&obj_id)
            .and_then(|o| o.int_fields.get(&field_id).copied())
            .unwrap_or(0)
    }

    /// JNI `SetIntField(jobject obj, jfieldID fieldID, jint val)`
    ///
    /// An invalid object handle is rejected: the field is not modified.
    pub fn set_int_field(&mut self, obj_ref: u32, field_id: u32, val: i32) {
        let Some(obj_id) = self.resolve_ref(obj_ref) else { return; };
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            obj.int_fields.insert(field_id, val);
        }
    }

    /// JNI `GetLongField(jobject obj, jfieldID fieldID)` - 64-bit native pointer fields
    pub fn get_long_field(&self, obj_ref: u32, field_id: u32) -> i64 {
        let Some(obj_id) = self.resolve_ref(obj_ref) else { return 0; };
        self.objects.get(&obj_id)
            .and_then(|o| o.long_fields.get(&field_id).copied())
            .unwrap_or(0)
    }

    /// JNI `SetLongField(jobject obj, jfieldID fieldID, jlong val)` - 64-bit native pointer fields
    pub fn set_long_field(&mut self, obj_ref: u32, field_id: u32, val: i64) {
        let Some(obj_id) = self.resolve_ref(obj_ref) else { return; };
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            obj.long_fields.insert(field_id, val);
        }
    }

    /// JNI `GetObjectField(jobject obj, jfieldID fieldID)`
    ///
    /// Returns the managed object id stored in the field (`0` for null), or `0`
    /// when the receiver handle is invalid. The object graph stores managed
    /// object ids; this id is an object identity, not a JNI reference handle.
    pub fn get_object_field(&self, obj_ref: u32, field_id: u32) -> u32 {
        let Some(obj_id) = self.resolve_ref(obj_ref) else { return 0; };
        self.objects.get(&obj_id)
            .and_then(|o| o.object_fields.get(&field_id).copied())
            .unwrap_or(0)
    }

    /// JNI `SetObjectField(jobject obj, jfieldID fieldID, jobject val)`
    ///
    /// `val` is a reference handle or `0` (null); any other value is rejected and
    /// the field is not modified. The graph stores the resolved managed object
    /// id, which is what the GC traces.
    pub fn set_object_field(&mut self, obj_ref: u32, field_id: u32, val: u32) {
        let Some(obj_id) = self.resolve_ref(obj_ref) else { return; };
        let Some(val_id) = self.resolve_ref_value(val) else { return; };
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            obj.object_fields.insert(field_id, val_id);
        }
    }

    /// JNI `NewObject(jclass clazz, jmethodID methodID, ...)`
    ///
    /// Returns a local reference handle to the new object.
    pub fn new_object(&mut self, class_id: u32) -> u32 {
        if !self.classes.contains_key(&class_id) || !self.reserve_local_ref() { return 0; }
        if self.next_object_id > OBJ_ID_CEILING { return 0; }
        let Some(next) = self.next_object_id.checked_add(1) else { return 0; };
        let id = self.next_object_id;
        self.next_object_id = next;

        let obj = JniObject {
            id,
            class_id,
            string_val: None,
            int_fields: BTreeMap::new(),
            long_fields: BTreeMap::new(),
            object_fields: BTreeMap::new(),
            array_elements: None,
        };

        self.objects.insert(id, obj);
        self.alloc_local_ref(id)
    }

    /// JNI `NewObjectArray(jsize length, jclass elementClass, jobject initialElement)`
    ///
    /// Returns a local reference handle to the new array. `initial_element` is a
    /// reference handle (or `0` for null); any other value is rejected.
    pub fn new_object_array(&mut self, length: usize, element_class_id: u32, initial_element: u32) -> u32 {
        if length > MAX_JNI_ARRAY_LENGTH {
            self.throw_new("java/lang/OutOfMemoryError", "JNI object array length exceeds bound");
            return 0;
        }
        if !self.classes.contains_key(&element_class_id) || !self.reserve_local_ref() { return 0; }
        let initial = match self.resolve_ref_value(initial_element) {
            Some(id) => id,
            None => return 0,
        };
        let mut elements = Vec::new();
        if elements.try_reserve_exact(length).is_err() { return 0; }
        elements.resize(length, initial);
        if self.next_object_id > OBJ_ID_CEILING { return 0; }
        let Some(next_id) = self.next_object_id.checked_add(1) else {
            return 0;
        };
        let id = self.next_object_id;
        self.next_object_id = next_id;

        let obj = JniObject {
            id,
            class_id: element_class_id,
            string_val: None,
            int_fields: BTreeMap::new(),
            long_fields: BTreeMap::new(),
            object_fields: BTreeMap::new(),
            array_elements: Some(elements),
        };

        self.objects.insert(id, obj);
        self.alloc_local_ref(id)
    }

    /// JNI `GetObjectArrayElement(jobjectArray array, jsize index)`
    ///
    /// Returns the managed object id stored at `index` (`0` for a null element),
    /// or `None` when the array handle is invalid or the index is out of range.
    /// As with [`JniEnv::get_object_field`], the returned id is an object
    /// identity in the graph, not a JNI reference handle.
    pub fn get_object_array_element(&self, array_ref: u32, index: usize) -> Option<u32> {
        let array_id = self.resolve_ref(array_ref)?;
        let obj = self.objects.get(&array_id)?;
        let elements = obj.array_elements.as_ref()?;
        elements.get(index).copied()
    }

    /// JNI `SetObjectArrayElement(jobjectArray array, jsize index, jobject val)`
    ///
    /// `val` is a reference handle or `0` (null); any other value is rejected.
    /// The graph stores the resolved managed object id.
    pub fn set_object_array_element(&mut self, array_ref: u32, index: usize, val: u32) -> bool {
        let Some(array_id) = self.resolve_ref(array_ref) else { return false; };
        let Some(val_id) = self.resolve_ref_value(val) else { return false; };
        if let Some(obj) = self.objects.get_mut(&array_id) {
            if let Some(elements) = obj.array_elements.as_mut() {
                if index < elements.len() {
                    elements[index] = val_id;
                    return true;
                }
            }
        }
        false
    }

    /// JNI `GetArrayLength(jarray array)`
    pub fn get_array_length(&self, array_ref: u32) -> usize {
        let Some(array_id) = self.resolve_ref(array_ref) else { return 0; };
        self.objects.get(&array_id)
            .and_then(|o| o.array_elements.as_ref().map(|a| a.len()))
            .unwrap_or(0)
    }

    /// JNI `ExceptionCheck()`
    pub fn exception_check(&self) -> bool {
        self.pending_exception.is_some()
    }

    /// JNI `ExceptionOccurred()`
    pub fn exception_occurred(&self) -> Option<u32> {
        self.pending_exception
    }

    /// JNI `ExceptionClear()`
    pub fn exception_clear(&mut self) {
        self.pending_exception = None;
    }

    /// JNI `ThrowNew(jclass clazz, const char* message)`
    ///
    /// The pending exception is recorded as the local reference handle of the
    /// exception object; [`JniEnv::exception_occurred`] returns that handle.
    pub fn throw_new(&mut self, class_name: &str, message: &str) -> i32 {
        let class_id = self.find_class(class_name).unwrap_or_else(|| self.register_class(class_name));
        let ex_ref = self.new_object(class_id);
        if ex_ref == 0 { return JNI_ERR; }
        let Some(ex_id) = self.resolve_ref(ex_ref) else { return JNI_ERR; };
        if let Some(obj) = self.objects.get_mut(&ex_id) {
            obj.string_val = Some(String::from(message));
        }
        self.pending_exception = Some(ex_ref);
        JNI_OK
    }

    /// Invokes a registered native function for a method ID.
    pub fn invoke_native_method(&mut self, class_id: u32, method_name: &str) -> Option<u64> {
        let cls = self.classes.get(&class_id)?;
        let mut matches = cls.registered_natives.iter().filter(|m| m.name == method_name);
        let address = matches.next()?.fn_ptr;
        if matches.next().is_some() {
            return None;
        }
        self.native_calls_executed = self.native_calls_executed.saturating_add(1);
        Some(address)
    }

    /// Resolve a registered entry without invoking its address. Overloads are
    /// distinguished by the full JNI method descriptor.
    pub fn resolve_native_method(&self, class_id: u32, name: &str, signature: &str) -> Option<u64> {
        self.classes.get(&class_id)?.registered_natives.iter()
            .find(|m| m.name == name && m.signature == signature)
            .map(|m| m.fn_ptr)
    }
}

/// Process-wide JavaVM structure.
pub struct JavaVM {
    env: JniEnv,
}

impl JavaVM {
    pub fn new() -> Self {
        Self { env: JniEnv::new() }
    }

    pub fn get_env(&mut self, version: u32) -> Result<&mut JniEnv, i32> {
        if version > JNI_VERSION_1_6 {
            return Err(JNI_ERR);
        }
        Ok(&mut self.env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overloaded_native_entries_resolve_exactly_and_replace_existing_bindings() {
        let mut env = JniEnv::new();
        let id = env.register_class("test/Native");
        let method = |sig: &str, addr| JNINativeMethod {
            name: String::from("call"), signature: String::from(sig), fn_ptr: addr,
        };
        assert_eq!(env.register_natives(id, &[method("()V", 1), method("(I)V", 2)]), JNI_OK);
        assert_eq!(env.invoke_native_method(id, "call"), None);
        assert_eq!(env.resolve_native_method(id, "call", "()V"), Some(1));
        assert_eq!(env.resolve_native_method(id, "call", "(I)V"), Some(2));
        assert_eq!(env.register_natives(id, &[method("()V", 3)]), JNI_OK);
        assert_eq!(env.resolve_native_method(id, "call", "()V"), Some(3));
        assert_eq!(env.register_natives(id, &[method("()V", 4), method("(J)V", 0)]), JNI_ERR);
        assert_eq!(env.resolve_native_method(id, "call", "()V"), Some(3));
    }

    #[test]
    fn test_jni_env_and_javavm() {
        let mut vm = JavaVM::new();
        let env = vm.get_env(JNI_VERSION_1_6).expect("get JniEnv");
        assert_eq!(env.version, JNI_VERSION_1_6);

        let str_class_id = env.find_class("java/lang/String").expect("find String");
        assert!(str_class_id > 0);

        let my_class_id = env.register_class("org/whispersystems/curve25519/Curve25519");
        assert!(my_class_id > 0);

        let mid = env
            .register_static_method(my_class_id, "calculateAgreement", "([B[B)[B")
            .expect("register_static_method");
        assert!(mid > 0);
        let found_mid = env.get_static_method_id(my_class_id, "calculateAgreement", "([B[B)[B");
        assert_eq!(found_mid, Some(mid));

        let native_fn = 0xDEADBEEF;
        assert_eq!(env.register_natives(my_class_id, &[JNINativeMethod {
            name: String::from("calculateAgreement"),
            signature: String::from("([B[B)[B"),
            fn_ptr: native_fn,
        }]), JNI_OK);

        let resolved_fn = env.invoke_native_method(my_class_id, "calculateAgreement");
        assert_eq!(resolved_fn, Some(native_fn));
        assert_eq!(env.native_calls_executed, 1);

        let str_obj = env.new_string_utf("interos_secure_key");
        assert_eq!(env.get_string_utf_chars(str_obj), Some("interos_secure_key"));

        let obj = env.new_object(my_class_id);
        assert!(obj > 0);
    }

    #[test]
    fn test_jni_field_and_method_fail_closed_exceptions() {
        let mut env = JniEnv::new();
        let cls_id = env.find_class("java/lang/String").unwrap();

        // 1. Missing field must fail closed and throw NoSuchFieldError
        assert!(!env.exception_check());
        let missing_field = env.get_field_id(cls_id, "mMissingField", "I");
        assert_eq!(missing_field, None);
        assert!(env.exception_check());
        // The pending exception is a local reference handle; resolve it to the
        // managed object id to inspect it.
        let ex_ref = env.exception_occurred().unwrap();
        let ex_obj = env.objects.get(&env.resolve_ref(ex_ref).unwrap()).unwrap();
        let cls = env.classes.get(&ex_obj.class_id).unwrap();
        assert_eq!(cls.name, "java/lang/NoSuchFieldError");
        let ex_str = ex_obj.string_val.as_deref().unwrap();
        assert!(ex_str.contains("mMissingField"));

        env.exception_clear();
        assert!(!env.exception_check());

        // 2. Missing method must fail closed and throw NoSuchMethodError
        let missing_method = env.get_method_id(cls_id, "nonExistentMethod", "()V");
        assert_eq!(missing_method, None);
        assert!(env.exception_check());
        let ex_ref2 = env.exception_occurred().unwrap();
        let obj2 = env.objects.get(&env.resolve_ref(ex_ref2).unwrap()).unwrap();
        let cls2 = env.classes.get(&obj2.class_id).unwrap();
        assert_eq!(cls2.name, "java/lang/NoSuchMethodError");
        let ex_str2 = obj2.string_val.as_deref().unwrap();
        assert!(ex_str2.contains("nonExistentMethod"));
    }

    #[test]
    fn test_jni_64bit_long_pointer_fields() {
        let mut env = JniEnv::new();
        let path_cls = env.find_class("android/graphics/Path").unwrap();
        let m_native_path_id = env.get_field_id(path_cls, "mNativePath", "J").expect("pre-registered mNativePath");

        let path_obj = env.new_object(path_cls);
        assert_eq!(env.get_long_field(path_obj, m_native_path_id), 0);

        // Store and read 64-bit native pointer handle
        let native_ptr: i64 = 0x7FFF_ABCD_EF01_2345i64;
        env.set_long_field(path_obj, m_native_path_id, native_ptr);
        assert_eq!(env.get_long_field(path_obj, m_native_path_id), native_ptr);
    }

    #[test]
    fn test_jni_reference_scoping_and_lifecycle() {
        let mut env = JniEnv::new();
        let _str_cls = env.find_class("java/lang/String").unwrap();

        let root_obj = env.new_string_utf("root");
        assert_eq!(env.get_object_ref_type(root_obj), JniRefType::LocalRefType);

        // Push local frame with capacity 16
        assert_eq!(env.push_local_frame(16), JNI_OK);
        let frame_obj1 = env.new_string_utf("child_frame_1");
        let frame_obj2 = env.new_string_utf("child_frame_2");

        // Convert frame_obj1 to global ref
        let global_obj = env.new_global_ref(frame_obj1);
        assert_eq!(env.get_object_ref_type(global_obj), JniRefType::GlobalRefType);

        // Pop local frame returning frame_obj2 (promoted to parent frame)
        let promoted = env.pop_local_frame(frame_obj2);
        assert_eq!(promoted, frame_obj2);

        // frame_obj1 is still alive as global ref
        assert_eq!(env.get_object_ref_type(global_obj), JniRefType::GlobalRefType);
        // frame_obj2 is alive in parent local frame
        assert_eq!(env.get_object_ref_type(frame_obj2), JniRefType::LocalRefType);

        // Delete global ref
        env.delete_global_ref(global_obj);
        // Now global_obj is no longer in any local frame, so it should be Invalid
        assert_eq!(env.get_object_ref_type(global_obj), JniRefType::InvalidRefType);
    }

    #[test]
    fn test_jni_object_survives_local_frame_pop_when_referenced_in_field() {
        let mut env = JniEnv::new();
        let obj_cls = env.find_class("java/lang/Object").unwrap();
        let parent_obj = env.new_object(obj_cls);

        // Push local frame
        assert_eq!(env.push_local_frame(16), JNI_OK);
        let child_obj = env.new_string_utf("child_payload");

        // Store child_obj in parent's object field #1. The object graph stores
        // managed object ids, so resolve the child's handle to its id now, while
        // the handle is still valid.
        env.set_object_field(parent_obj, 1, child_obj);
        let child_id = env.resolve_ref(child_obj).unwrap();

        // Pop frame without promoting child_obj (returning 0)
        env.pop_local_frame(0);

        // The child's local reference handle died with the frame ...
        assert_eq!(env.get_object_ref_type(child_obj), JniRefType::InvalidRefType);
        // ... so the string operation rejects the deleted handle. (This assertion
        // used to expect `Some("child_payload")`, which reported the object as
        // readable through a reference that had already been released -- the
        // exact inconsistency this handle table removes.)
        assert_eq!(env.get_string_utf_chars(child_obj), None);

        // But the managed object is STILL REACHABLE from the parent_obj root!
        assert!(env.is_reachable(child_id));

        // GC sweep must NOT collect it because it is reachable from parent_obj
        let swept = env.collect_garbage();
        assert_eq!(swept, 0);
        // The object's payload is intact for anyone holding a valid reference.
        assert_eq!(
            env.objects.get(&child_id).unwrap().string_val.as_deref(),
            Some("child_payload")
        );
    }

    #[test]
    fn test_jni_find_class_fail_closed_on_unknown() {
        let mut env = JniEnv::new();

        // Standard framework class succeeds
        assert!(env.find_class("android/os/Bundle").is_some());

        // Unknown class must fail closed and throw NoClassDefFoundError
        assert!(!env.exception_check());
        let unknown = env.find_class("com/malicious/UnknownExploit");
        assert_eq!(unknown, None);
        assert!(env.exception_check());

        // The pending exception is a local reference handle; resolve it to the
        // managed object id to inspect it.
        let ex_ref = env.exception_occurred().unwrap();
        let ex_obj = env.objects.get(&env.resolve_ref(ex_ref).unwrap()).unwrap();
        let ex_cls = env.classes.get(&ex_obj.class_id).unwrap();
        assert_eq!(ex_cls.name, "java/lang/NoClassDefFoundError");
    }

    #[test]
    fn test_jni_garbage_collection_and_cyclic_graphs() {
        let mut env = JniEnv::new();
        let obj_cls = env.find_class("java/lang/Object").unwrap();

        let a = env.new_object(obj_cls);
        let b = env.new_object(obj_cls);
        // `is_reachable` works on managed object ids, so resolve the handles.
        let a_id = env.resolve_ref(a).unwrap();
        let b_id = env.resolve_ref(b).unwrap();

        // Create cycle: a.field[1] = b, b.field[1] = a
        env.set_object_field(a, 1, b);
        env.set_object_field(b, 1, a);

        // While a is in root local frame, both a and b are reachable
        assert!(env.is_reachable(a_id));
        assert!(env.is_reachable(b_id));
        assert_eq!(env.collect_garbage(), 0);

        // Allocate disconnected garbage object c
        let c = env.new_string_utf("temporary_garbage");
        let c_id = env.resolve_ref(c).unwrap();
        // Delete c from local frame
        env.delete_local_ref(c);
        assert!(!env.is_reachable(c_id));

        // GC sweeps c, preserving cyclic a <-> b
        let swept = env.collect_garbage();
        assert_eq!(swept, 1);
        assert!(env.is_reachable(a_id));
        assert!(env.is_reachable(b_id));
    }

    #[test]
    fn test_jni_weak_global_ref_lifecycle() {
        let mut env = JniEnv::new();
        let str_obj = env.new_string_utf("weak_target");
        // `is_reachable` works on managed object ids, so resolve the handle.
        let str_id = env.resolve_ref(str_obj).unwrap();

        let weak_ref = env.new_weak_global_ref(str_obj);
        assert_eq!(env.get_object_ref_type(weak_ref), JniRefType::WeakGlobalRefType);
        assert!(env.is_same_object(weak_ref, str_obj));

        // Delete local reference to str_obj so it has only weak reference
        env.delete_local_ref(str_obj);
        assert!(!env.is_reachable(str_id));

        // Sweep garbage
        let swept = env.collect_garbage();
        assert_eq!(swept, 1);

        // Once collected, the weak ref is cleared: it compares equal to 0 (NULL),
        // reports an invalid reference type, and resolves to null -- never to the
        // object it used to point at.
        assert!(env.is_same_object(weak_ref, 0));
        assert_eq!(env.get_object_ref_type(weak_ref), JniRefType::InvalidRefType);
        assert_eq!(env.resolve_weak_global_ref(weak_ref), 0);

        env.delete_weak_global_ref(weak_ref);
    }

    #[test]
    fn test_jni_local_capacity_and_external_vm_roots() {
        let mut env = JniEnv::new();

        // 1. ensure_local_capacity
        assert_eq!(env.ensure_local_capacity(1024), JNI_OK);
        assert_eq!(env.local_frames.last().unwrap().capacity, 1024);
        assert_eq!(env.ensure_local_capacity(8192), JNI_ERR);

        // 2. Objects kept alive via external VM registers. VM registers are
        //    external GC roots holding managed object ids, so resolve the handle
        //    to its id before dropping the local reference.
        let obj_str = env.new_string_utf("held_by_vm_register");
        let obj_id = env.resolve_ref(obj_str).unwrap();
        env.delete_local_ref(obj_str);
        assert!(!env.is_reachable(obj_id));

        env.set_vm_registers(&[obj_id, 0, 42]);
        assert!(env.is_reachable(obj_id));

        let swept = env.collect_garbage();
        assert_eq!(swept, 0);
        // The object survives via the external root, but the deleted local
        // reference handle is dead and is rejected by the string operations.
        assert!(env.objects.contains_key(&obj_id));
        assert_eq!(env.get_string_utf_chars(obj_str), None);

        // Clear VM registers -> object swept
        env.set_vm_registers(&[]);
        assert!(!env.is_reachable(obj_id));
        let swept2 = env.collect_garbage();
        assert_eq!(swept2, 1);
    }

    #[test]
    fn modified_utf8_counts_nul_and_utf16_surrogate_pairs() {
        let mut env = JniEnv::new();
        let id = env.new_string_utf("A\0é😀");
        assert_eq!(env.get_string_length(id), 5);
        assert_eq!(env.get_string_utf_length(id), 11);
        let mut out = [0xa5; 12];
        assert_eq!(env.copy_modified_utf8(id, &mut out[..11]), None);
        assert_eq!(out, [0xa5; 12]);
        assert_eq!(env.copy_modified_utf8(id, &mut out), Some(11));
        assert_eq!(out, [0x41, 0xc0, 0x80, 0xc3, 0xa9, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80, 0]);
    }

    #[test]
    fn local_reference_ceiling_prevents_untracked_allocations() {
        let mut env = JniEnv::new();
        let class = env.find_class("java/lang/Object").unwrap();
        for _ in 0..MAX_LOCAL_FRAME_CAPACITY {
            assert_ne!(env.new_object(class), 0);
        }
        let count = env.objects.len();
        assert_eq!(env.ensure_local_capacity(1), JNI_ERR);
        assert_eq!(env.new_object(class), 0);
        assert_eq!(env.new_string_utf("overflow"), 0);
        assert_eq!(env.new_object_array(1, class, 0), 0);
        assert_eq!(env.objects.len(), count);
    }

    #[test]
    fn test_jni_bounds_dangling_handles_and_registration_errors() {
        let mut env = JniEnv::new();

        // 1. register_{field,method,static_method} return Err on nonexistent class instead of panicking
        assert_eq!(env.register_field(999_999, "x", "I"), Err(JNI_ERR));
        assert_eq!(env.register_method(999_999, "m", "()V"), Err(JNI_ERR));
        assert_eq!(env.register_static_method(999_999, "sm", "()V"), Err(JNI_ERR));

        // 2. new_object_array bounds oversized lengths and throws OutOfMemoryError
        let obj_cls = env.find_class("java/lang/Object").unwrap();
        assert_eq!(env.new_object_array(MAX_JNI_ARRAY_LENGTH + 1, obj_cls, 0), 0);
        assert!(env.exception_check());
        env.exception_clear();

        // 3. push_local_frame bounds frame stack depth and capacity
        assert_eq!(env.push_local_frame(MAX_LOCAL_FRAME_CAPACITY + 1), JNI_ERR);
        for _ in 1..MAX_LOCAL_FRAME_DEPTH {
            assert_eq!(env.push_local_frame(8), JNI_OK);
        }
        assert_eq!(env.push_local_frame(8), JNI_ERR);

        // 4. is_same_object returns false for dangling handles
        assert!(env.is_same_object(0, 0));
        assert!(!env.is_same_object(999_999, 0));
        assert!(!env.is_same_object(0, 999_999));
        assert!(!env.is_same_object(999_999, 999_999));
        assert!(!env.is_same_object(999_999, 888_888));
    }

    #[test]
    fn deleted_local_reference_cannot_be_used() {
        let mut env = JniEnv::new();
        let obj_cls = env.find_class("java/lang/Object").unwrap();
        let field_id = env.register_field(obj_cls, "value", "I").unwrap();

        // A string reference and an object reference, both local.
        let s = env.new_string_utf("payload");
        let o = env.new_object(obj_cls);
        env.set_int_field(o, field_id, 42);
        let o_id = env.resolve_ref(o).unwrap();

        assert_eq!(env.get_object_ref_type(s), JniRefType::LocalRefType);
        assert_eq!(env.get_object_ref_type(o), JniRefType::LocalRefType);

        env.delete_local_ref(s);
        env.delete_local_ref(o);

        // Both handles are now invalid ...
        assert_eq!(env.get_object_ref_type(s), JniRefType::InvalidRefType);
        assert_eq!(env.get_object_ref_type(o), JniRefType::InvalidRefType);
        // ... the string operation rejects the deleted string handle ...
        assert_eq!(env.get_string_utf_chars(s), None);
        // ... and the field operations reject the deleted object handle: the read
        // returns the JNI default and the write leaves the object untouched.
        assert_eq!(env.get_int_field(o, field_id), 0);
        env.set_int_field(o, field_id, 99);
        assert_eq!(
            env.objects.get(&o_id).unwrap().int_fields.get(&field_id),
            Some(&42),
            "a write through a deleted handle must not mutate the object"
        );
    }

    #[test]
    fn local_global_and_weak_handles_are_distinct() {
        let mut env = JniEnv::new();
        let s = env.new_string_utf("target");
        let s_id = env.resolve_ref(s).unwrap();

        let global = env.new_global_ref(s);
        let weak = env.new_weak_global_ref(s);

        // The three handles are distinct values ...
        assert_ne!(s, global);
        assert_ne!(s, weak);
        assert_ne!(global, weak);
        // ... and each reports its own reference kind.
        assert_eq!(env.get_object_ref_type(s), JniRefType::LocalRefType);
        assert_eq!(env.get_object_ref_type(global), JniRefType::GlobalRefType);
        assert_eq!(env.get_object_ref_type(weak), JniRefType::WeakGlobalRefType);
        // All three denote the same object.
        assert!(env.is_same_object(s, global));
        assert!(env.is_same_object(s, weak));
        assert!(env.is_same_object(global, weak));
        // The weak handle resolves to the managed object id while the referent lives.
        assert_eq!(env.resolve_weak_global_ref(weak), s_id);
    }

    #[test]
    fn a_global_reference_survives_its_local_frame() {
        let mut env = JniEnv::new();
        // Create the target inside a child local frame.
        assert_eq!(env.push_local_frame(16), JNI_OK);
        let local = env.new_string_utf("global_target");
        let local_id = env.resolve_ref(local).unwrap();
        let global = env.new_global_ref(local);
        assert_eq!(env.get_object_ref_type(global), JniRefType::GlobalRefType);

        // Pop the child frame: the local handle dies with it ...
        assert_eq!(env.pop_local_frame(0), 0);
        assert_eq!(env.get_object_ref_type(local), JniRefType::InvalidRefType);
        assert_eq!(env.get_string_utf_chars(local), None);

        // ... but the global handle survives and still resolves to the same object.
        assert_eq!(env.get_object_ref_type(global), JniRefType::GlobalRefType);
        assert_eq!(env.resolve_ref(global).unwrap(), local_id);
        assert_eq!(env.get_string_utf_chars(global), Some("global_target"));

        // The global reference keeps the object alive across a GC sweep.
        assert!(env.is_reachable(local_id));
        assert_eq!(env.collect_garbage(), 0);
    }
}
