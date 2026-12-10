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

/// JNI reference type categorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JniRefType {
    InvalidRefType = 0,
    LocalRefType = 1,
    GlobalRefType = 2,
    WeakGlobalRefType = 3,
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
pub struct JniEnv {
    pub version: u32,
    classes: BTreeMap<u32, JniClass>,
    class_name_map: BTreeMap<String, u32>,
    objects: BTreeMap<u32, JniObject>,
    local_frames: Vec<LocalFrame>,
    global_refs: BTreeSet<u32>,
    weak_global_refs: BTreeSet<u32>,
    next_class_id: u32,
    next_method_id: u32,
    next_field_id: u32,
    next_object_id: u32,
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
            global_refs: BTreeSet::new(),
            weak_global_refs: BTreeSet::new(),
            next_class_id: 1,
            next_method_id: 1,
            next_field_id: 1,
            next_object_id: 1,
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
    pub fn set_vm_registers(&mut self, regs: &[u32]) {
        self.vm_registers = regs.to_vec();
    }

    /// Sets active VM static fields as external GC roots.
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
    /// Pops the active frame and releases local references created within it, returning result promoted to parent frame.
    /// Does not immediately destroy heap objects; reachability determines lifecycle.
    pub fn pop_local_frame(&mut self, result: u32) -> u32 {
        if self.local_frames.len() > 1 {
            self.local_frames.pop();
        }
        if result == 0 { return 0; }
        if !self.objects.contains_key(&result) || !self.reserve_local_ref() { return 0; }
        self.track_local_ref(result);
        result
    }

    /// JNI `DeleteLocalRef(jobject obj)`
    /// Releases the local reference handle from the active local frame.
    pub fn delete_local_ref(&mut self, obj_id: u32) {
        if let Some(frame) = self.local_frames.last_mut() {
            if let Some(pos) = frame.refs.iter().position(|&x| x == obj_id) {
                frame.refs.remove(pos);
            }
        }
    }

    /// JNI `NewGlobalRef(jobject lobj)`
    pub fn new_global_ref(&mut self, obj_id: u32) -> u32 {
        if obj_id == 0 || !self.objects.contains_key(&obj_id) {
            return 0;
        }
        self.global_refs.insert(obj_id);
        obj_id
    }

    /// JNI `DeleteGlobalRef(jobject gref)`
    pub fn delete_global_ref(&mut self, obj_id: u32) {
        self.global_refs.remove(&obj_id);
    }

    /// JNI `NewWeakGlobalRef(jobject obj)`
    pub fn new_weak_global_ref(&mut self, obj_id: u32) -> u32 {
        if obj_id == 0 || !self.objects.contains_key(&obj_id) {
            return 0;
        }
        self.weak_global_refs.insert(obj_id);
        obj_id
    }

    /// JNI `DeleteWeakGlobalRef(jweak wref)`
    pub fn delete_weak_global_ref(&mut self, obj_id: u32) {
        self.weak_global_refs.remove(&obj_id);
    }

    /// Resolves a weak global reference; returns 0 if the object was collected.
    pub fn resolve_weak_global_ref(&self, weak_ref: u32) -> u32 {
        if weak_ref == 0 || !self.weak_global_refs.contains(&weak_ref) {
            0
        } else if self.objects.contains_key(&weak_ref) {
            weak_ref
        } else {
            0
        }
    }

    /// JNI `IsSameObject(jobject ref1, jobject ref2)`
    pub fn is_same_object(&self, ref1: u32, ref2: u32) -> bool {
        let resolve = |r: u32| -> Option<u32> {
            if r == 0 {
                Some(0)
            } else if self.objects.contains_key(&r) {
                Some(r)
            } else if self.weak_global_refs.contains(&r) {
                Some(0)
            } else {
                None
            }
        };
        match (resolve(ref1), resolve(ref2)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// JNI `GetObjectRefType(jobject obj)`
    pub fn get_object_ref_type(&self, obj_id: u32) -> JniRefType {
        if obj_id == 0 || !self.objects.contains_key(&obj_id) {
            return JniRefType::InvalidRefType;
        }
        if self.global_refs.contains(&obj_id) {
            return JniRefType::GlobalRefType;
        }
        if self.weak_global_refs.contains(&obj_id) {
            return JniRefType::WeakGlobalRefType;
        }
        if self.local_frames.iter().any(|f| f.refs.contains(&obj_id)) {
            return JniRefType::LocalRefType;
        }
        JniRefType::InvalidRefType
    }

    /// Determines if an object is reachable from the JNI GC root set (local frames, global refs,
    /// VM registers, static fields, or transitively via object fields and array elements).
    pub fn is_reachable(&self, target_id: u32) -> bool {
        if target_id == 0 || !self.objects.contains_key(&target_id) {
            return false;
        }
        let mut visited = BTreeSet::new();
        let mut queue = Vec::new();

        for &g in &self.global_refs {
            if g != 0 && visited.insert(g) {
                queue.push(g);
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
    pub fn collect_garbage(&mut self) -> usize {
        let mut reachable = BTreeSet::new();
        let mut queue = Vec::new();

        for &g in &self.global_refs {
            if g != 0 && self.objects.contains_key(&g) && reachable.insert(g) {
                queue.push(g);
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
    pub fn new_string_utf(&mut self, s: &str) -> u32 {
        if !self.reserve_local_ref() { return 0; }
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
        self.track_local_ref(id);
        id
    }

    /// JNI `GetStringUTFChars(jstring str, jboolean* isCopy)`
    pub fn get_string_utf_chars(&self, str_obj_id: u32) -> Option<&str> {
        let obj = self.objects.get(&str_obj_id)?;
        obj.string_val.as_deref()
    }

    /// JNI `GetStringLength(jstring str)`
    pub fn get_string_length(&self, str_obj_id: u32) -> usize {
        self.get_string_utf_chars(str_obj_id)
            .map(|s| s.encode_utf16().count())
            .unwrap_or(0)
    }

    /// JNI `GetStringUTFLength(jstring str)`
    pub fn get_string_utf_length(&self, str_obj_id: u32) -> usize {
        self.get_string_utf_chars(str_obj_id)
            .map(|s| s.encode_utf16().map(|unit| match unit {
                1..=0x7f => 1usize,
                0..=0x7ff => 2,
                _ => 3,
            }).sum())
            .unwrap_or(0)
    }

    /// Copy the JNI byte representation into a caller-owned buffer, including
    /// its terminating NUL. Managed Rust strings remain ordinary UTF-8.
    pub fn copy_modified_utf8(&self, str_obj_id: u32, out: &mut [u8]) -> Option<usize> {
        let source = self.get_string_utf_chars(str_obj_id)?;
        let length = self.get_string_utf_length(str_obj_id);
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
    pub fn release_string_utf_chars(&self, _str_obj_id: u32, _chars: &str) {
        // No-op for managed string references
    }

    /// JNI `GetIntField(jobject obj, jfieldID fieldID)`
    pub fn get_int_field(&self, obj_id: u32, field_id: u32) -> i32 {
        self.objects.get(&obj_id)
            .and_then(|o| o.int_fields.get(&field_id).copied())
            .unwrap_or(0)
    }

    /// JNI `SetIntField(jobject obj, jfieldID fieldID, jint val)`
    pub fn set_int_field(&mut self, obj_id: u32, field_id: u32, val: i32) {
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            obj.int_fields.insert(field_id, val);
        }
    }

    /// JNI `GetLongField(jobject obj, jfieldID fieldID)` - 64-bit native pointer fields
    pub fn get_long_field(&self, obj_id: u32, field_id: u32) -> i64 {
        self.objects.get(&obj_id)
            .and_then(|o| o.long_fields.get(&field_id).copied())
            .unwrap_or(0)
    }

    /// JNI `SetLongField(jobject obj, jfieldID fieldID, jlong val)` - 64-bit native pointer fields
    pub fn set_long_field(&mut self, obj_id: u32, field_id: u32, val: i64) {
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            obj.long_fields.insert(field_id, val);
        }
    }

    /// JNI `GetObjectField(jobject obj, jfieldID fieldID)`
    pub fn get_object_field(&self, obj_id: u32, field_id: u32) -> u32 {
        self.objects.get(&obj_id)
            .and_then(|o| o.object_fields.get(&field_id).copied())
            .unwrap_or(0)
    }

    /// JNI `SetObjectField(jobject obj, jfieldID fieldID, jobject val)`
    pub fn set_object_field(&mut self, obj_id: u32, field_id: u32, val: u32) {
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            obj.object_fields.insert(field_id, val);
        }
    }

    /// JNI `NewObject(jclass clazz, jmethodID methodID, ...)`
    pub fn new_object(&mut self, class_id: u32) -> u32 {
        if !self.classes.contains_key(&class_id) || !self.reserve_local_ref() { return 0; }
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
        self.track_local_ref(id);
        id
    }

    /// JNI `NewObjectArray(jsize length, jclass elementClass, jobject initialElement)`
    pub fn new_object_array(&mut self, length: usize, element_class_id: u32, initial_element: u32) -> u32 {
        if length > MAX_JNI_ARRAY_LENGTH {
            self.throw_new("java/lang/OutOfMemoryError", "JNI object array length exceeds bound");
            return 0;
        }
        if !self.classes.contains_key(&element_class_id) || !self.reserve_local_ref() { return 0; }
        let mut elements = Vec::new();
        if elements.try_reserve_exact(length).is_err() { return 0; }
        elements.resize(length, initial_element);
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
        self.track_local_ref(id);
        id
    }

    /// JNI `GetObjectArrayElement(jobjectArray array, jsize index)`
    pub fn get_object_array_element(&self, array_id: u32, index: usize) -> Option<u32> {
        let obj = self.objects.get(&array_id)?;
        let elements = obj.array_elements.as_ref()?;
        elements.get(index).copied()
    }

    /// JNI `SetObjectArrayElement(jobjectArray array, jsize index, jobject val)`
    pub fn set_object_array_element(&mut self, array_id: u32, index: usize, val: u32) -> bool {
        if let Some(obj) = self.objects.get_mut(&array_id) {
            if let Some(elements) = obj.array_elements.as_mut() {
                if index < elements.len() {
                    elements[index] = val;
                    return true;
                }
            }
        }
        false
    }

    /// JNI `GetArrayLength(jarray array)`
    pub fn get_array_length(&self, array_id: u32) -> usize {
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
    pub fn throw_new(&mut self, class_name: &str, message: &str) -> i32 {
        let class_id = self.find_class(class_name).unwrap_or_else(|| self.register_class(class_name));
        let ex_obj = self.new_object(class_id);
        if ex_obj == 0 { return JNI_ERR; }
        if let Some(obj) = self.objects.get_mut(&ex_obj) {
            obj.string_val = Some(String::from(message));
        }
        self.pending_exception = Some(ex_obj);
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
        let ex_obj = env.exception_occurred().unwrap();
        let obj = env.objects.get(&ex_obj).unwrap();
        let cls = env.classes.get(&obj.class_id).unwrap();
        assert_eq!(cls.name, "java/lang/NoSuchFieldError");
        let ex_str = obj.string_val.as_deref().unwrap();
        assert!(ex_str.contains("mMissingField"));

        env.exception_clear();
        assert!(!env.exception_check());

        // 2. Missing method must fail closed and throw NoSuchMethodError
        let missing_method = env.get_method_id(cls_id, "nonExistentMethod", "()V");
        assert_eq!(missing_method, None);
        assert!(env.exception_check());
        let ex_obj2 = env.exception_occurred().unwrap();
        let obj2 = env.objects.get(&ex_obj2).unwrap();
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

        // Store child_obj in parent's object field #1
        env.set_object_field(parent_obj, 1, child_obj);

        // Pop frame without promoting child_obj (returning 0)
        env.pop_local_frame(0);

        // child_obj is no longer a local reference in current frame
        assert_eq!(env.get_object_ref_type(child_obj), JniRefType::InvalidRefType);

        // But child_obj is STILL REACHABLE from parent_obj root!
        assert!(env.is_reachable(child_obj));

        // GC sweep must NOT collect child_obj because it is reachable from parent_obj
        let swept = env.collect_garbage();
        assert_eq!(swept, 0);
        assert_eq!(env.get_string_utf_chars(child_obj), Some("child_payload"));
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

        let ex_id = env.exception_occurred().unwrap();
        let ex_obj = env.objects.get(&ex_id).unwrap();
        let ex_cls = env.classes.get(&ex_obj.class_id).unwrap();
        assert_eq!(ex_cls.name, "java/lang/NoClassDefFoundError");
    }

    #[test]
    fn test_jni_garbage_collection_and_cyclic_graphs() {
        let mut env = JniEnv::new();
        let obj_cls = env.find_class("java/lang/Object").unwrap();

        let a = env.new_object(obj_cls);
        let b = env.new_object(obj_cls);

        // Create cycle: a.field[1] = b, b.field[1] = a
        env.set_object_field(a, 1, b);
        env.set_object_field(b, 1, a);

        // While a is in root local frame, both a and b are reachable
        assert!(env.is_reachable(a));
        assert!(env.is_reachable(b));
        assert_eq!(env.collect_garbage(), 0);

        // Allocate disconnected garbage object c
        let c = env.new_string_utf("temporary_garbage");
        // Delete c from local frame
        env.delete_local_ref(c);
        assert!(!env.is_reachable(c));

        // GC sweeps c, preserving cyclic a <-> b
        let swept = env.collect_garbage();
        assert_eq!(swept, 1);
        assert!(env.is_reachable(a));
        assert!(env.is_reachable(b));
    }

    #[test]
    fn test_jni_weak_global_ref_lifecycle() {
        let mut env = JniEnv::new();
        let str_obj = env.new_string_utf("weak_target");

        let weak_ref = env.new_weak_global_ref(str_obj);
        assert_eq!(env.get_object_ref_type(weak_ref), JniRefType::WeakGlobalRefType);
        assert!(env.is_same_object(weak_ref, str_obj));

        // Delete local reference to str_obj so it has only weak reference
        env.delete_local_ref(str_obj);
        assert!(!env.is_reachable(str_obj));

        // Sweep garbage
        let swept = env.collect_garbage();
        assert_eq!(swept, 1);

        // Once collected, weak ref compares equal to 0 (NULL)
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

        // 2. Objects kept alive via external VM registers
        let obj_str = env.new_string_utf("held_by_vm_register");
        env.delete_local_ref(obj_str);
        assert!(!env.is_reachable(obj_str));

        env.set_vm_registers(&[obj_str, 0, 42]);
        assert!(env.is_reachable(obj_str));

        let swept = env.collect_garbage();
        assert_eq!(swept, 0);
        assert_eq!(env.get_string_utf_chars(obj_str), Some("held_by_vm_register"));

        // Clear VM registers -> object swept
        env.set_vm_registers(&[]);
        assert!(!env.is_reachable(obj_str));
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
}
