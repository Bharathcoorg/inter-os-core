// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! `android.content.Intent` and `android.os.Bundle` framework dispatchers.

use super::*;

impl DalvikVmState {
    fn require_bundle_or_intent_map(
        &self,
        id: u32,
    ) -> Result<&BTreeMap<String, BundleValue>, DalvikVmError> {
        if id == 0 {
            return Err(DalvikVmError::NullPointerDereference);
        }
        match &self.get_object(id)?.payload {
            ObjectPayload::Bundle(map) | ObjectPayload::Intent { extras: map, .. } => Ok(map),
            _ => Err(DalvikVmError::InvalidBytecode),
        }
    }

    fn require_bundle_or_intent_map_mut(
        &mut self,
        id: u32,
    ) -> Result<&mut BTreeMap<String, BundleValue>, DalvikVmError> {
        if id == 0 {
            return Err(DalvikVmError::NullPointerDereference);
        }
        match &mut self.get_object_mut(id)?.payload {
            ObjectPayload::Bundle(map) | ObjectPayload::Intent { extras: map, .. } => Ok(map),
            _ => Err(DalvikVmError::InvalidBytecode),
        }
    }

    fn bundle_get_value(&self, id: u32, key: &str) -> Result<Option<BundleValue>, DalvikVmError> {
        Ok(self.require_bundle_or_intent_map(id)?.get(key).cloned())
    }

    fn bundle_insert_value(
        &mut self,
        id: u32,
        key: String,
        val: BundleValue,
    ) -> Result<(), DalvikVmError> {
        self.require_bundle_or_intent_map_mut(id)?.insert(key, val);
        Ok(())
    }

    fn bundle_remove_value(&mut self, id: u32, key: &str) -> Result<(), DalvikVmError> {
        self.require_bundle_or_intent_map_mut(id)?.remove(key);
        Ok(())
    }

    fn bundle_contains_key(&self, id: u32, key: &str) -> Result<bool, DalvikVmError> {
        Ok(self.require_bundle_or_intent_map(id)?.contains_key(key))
    }

    fn extract_string_array_list(&self, list_id: u32) -> Result<Vec<String>, DalvikVmError> {
        let obj = self.get_object(list_id)?;
        let items = match &obj.payload {
            ObjectPayload::ArrayList(items) => items,
            _ => return Err(DalvikVmError::InvalidBytecode),
        };
        let mut out = Vec::with_capacity(items.len());
        for &item_id in items {
            if item_id == 0 {
                continue;
            }
            let s = self
                .get_string_payload(item_id)
                .ok_or(DalvikVmError::InvalidBytecode)?;
            out.push(s);
        }
        Ok(out)
    }

    fn allocate_string_array_list(&mut self, items: &[String]) -> Result<u32, DalvikVmError> {
        let list_id = self.allocate_object("Ljava/util/ArrayList;")?;
        let mut ids = Vec::with_capacity(items.len());
        for s in items {
            ids.push(self.allocate_string(s)?);
        }
        if let Ok(obj) = self.get_object_mut(list_id) {
            obj.payload = ObjectPayload::ArrayList(ids);
        }
        Ok(list_id)
    }

    fn resolve_bundle_parcelable(&mut self, val: Option<BundleValue>) -> Result<u32, DalvikVmError> {
        match val {
            Some(BundleValue::Parcelable(id)) => {
                if id != 0 && self.get_object(id).is_ok() {
                    Ok(id)
                } else {
                    Ok(0)
                }
            }
            Some(BundleValue::Bundle(sub)) => {
                let b_id = self.allocate_object("Landroid/os/Bundle;")?;
                if let Ok(obj) = self.get_object_mut(b_id) {
                    obj.payload = ObjectPayload::Bundle(sub);
                }
                Ok(b_id)
            }
            _ => Ok(0),
        }
    }

    fn resolve_bundle_serializable(
        &mut self,
        val: Option<BundleValue>,
    ) -> Result<u32, DalvikVmError> {
        match val {
            Some(BundleValue::Serializable(id)) => {
                if id != 0 && self.get_object(id).is_ok() {
                    Ok(id)
                } else {
                    Ok(0)
                }
            }
            Some(BundleValue::String(s)) => self.allocate_string(&s),
            Some(BundleValue::StringArrayList(items)) => self.allocate_string_array_list(&items),
            _ => Ok(0),
        }
    }

    fn resolve_bundle_subbundle(&mut self, val: Option<BundleValue>) -> Result<u32, DalvikVmError> {
        match val {
            Some(BundleValue::Bundle(sub)) => {
                let b_id = self.allocate_object("Landroid/os/Bundle;")?;
                if let Ok(obj) = self.get_object_mut(b_id) {
                    obj.payload = ObjectPayload::Bundle(sub);
                }
                Ok(b_id)
            }
            _ => Ok(0),
        }
    }

    fn resolve_bundle_string_array_list(
        &mut self,
        val: Option<BundleValue>,
    ) -> Result<u32, DalvikVmError> {
        match val {
            Some(BundleValue::StringArrayList(items)) => self.allocate_string_array_list(&items),
            _ => Ok(0),
        }
    }

    pub(super) fn dispatch_intent_method(
        &mut self,
        dex: &DexPackage,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
    ) -> Result<u32, DalvikVmError> {
            match method_name {
                "<init>" => {
                    if !arg_values.is_empty() {
                        let receiver_id = arg_values[0];
                        let action = if arg_values.len() > 1 {
                            let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                                self.string_registers[arg_registers[1]].as_deref()
                            } else {
                                None
                            };
                            self.resolve_string_arg(dex, arg_values[1], shadow)
                        } else {
                            None
                        };
                        let mut component = None;
                        let mut package_name = None;
                        if arg_values.len() >= 3 {
                            if let Ok(cls_obj) = self.get_object(arg_values[2]) {
                                if let ObjectPayload::Class { descriptor } = &cls_obj.payload {
                                    component = Some(descriptor.clone());
                                }
                            }
                            if component.is_none() {
                                let s = arg_registers.get(2).and_then(|&r| self.string_registers.get(r).and_then(|v| v.as_deref()));
                                component = self.resolve_string_arg(dex, arg_values[2], s);
                            }
                            if !self.package_name.is_empty() {
                                package_name = Some(self.package_name.clone());
                            }
                        }
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::Intent {
                                action: if arg_values.len() >= 3 { None } else { action },
                                categories: Vec::new(),
                                data_uri: None,
                                extras: BTreeMap::new(),
                                package_name,
                                component,
                            };
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "setAction" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let shadow = if arg_registers.len() > 1 && arg_registers[1] < self.string_registers.len() {
                        self.string_registers[arg_registers[1]].as_deref()
                    } else {
                        None
                    };
                    let action = self.resolve_string_arg(dex, arg_values[1], shadow);
                    if let Ok(obj) = self.get_object_mut(receiver_id) {
                        if let ObjectPayload::Intent { action: act, .. } = &mut obj.payload {
                            *act = action;
                        }
                    }
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "getAction" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let action = if let Ok(obj) = self.get_object(receiver_id) {
                        match &obj.payload {
                            ObjectPayload::Intent { action: Some(a), .. } => Some(a.clone()),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    match action {
                        Some(a) => {
                            let id = self.allocate_string(&a)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(a);
                            Ok(id)
                        }
                        None => {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                }
                "putExtra" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Intent.putExtra")));
                    }
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val_bundle = match self.current_invoke_proto.as_deref() {
                        Some("LLZ") => BundleValue::Boolean(arg_values[2] != 0),
                        Some("LLI" | "LLB" | "LLS" | "LLC") => {
                            BundleValue::Int(arg_values[2] as i32)
                        }
                        Some("LLF") => BundleValue::Float(arg_values[2]),
                        Some("LLJ" | "LLD") => {
                            let lo = arg_values[2] as u64;
                            let hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                            BundleValue::Long(((hi << 32) | lo) as i64)
                        }
                        Some("LLL") => {
                            if let Some(s) =
                                self.resolve_arg_string(dex, arg_registers, arg_values, 2)
                            {
                                BundleValue::String(s)
                            } else if arg_values[2] == 0 {
                                BundleValue::Parcelable(0)
                            } else {
                                let obj = self.get_object(arg_values[2])?;
                                match &obj.payload {
                                    ObjectPayload::Bundle(map) => {
                                        BundleValue::Bundle(map.clone())
                                    }
                                    ObjectPayload::ArrayList(_)
                                    | ObjectPayload::HashMap(_)
                                    | ObjectPayload::BoxedInteger(_)
                                    | ObjectPayload::BoxedLong(_)
                                    | ObjectPayload::BoxedBoolean(_) => {
                                        BundleValue::Serializable(arg_values[2])
                                    }
                                    _ => BundleValue::Parcelable(arg_values[2]),
                                }
                            }
                        }
                        _ => {
                            if arg_values.len() >= 4 {
                                let lo = arg_values[2] as u64;
                                let hi = arg_values[3] as u64;
                                BundleValue::Long(((hi << 32) | lo) as i64)
                            } else if let Some(s) =
                                self.resolve_arg_string(dex, arg_registers, arg_values, 2)
                            {
                                BundleValue::String(s)
                            } else if arg_values[2] != 0 && arg_values[2] != receiver_id {
                                if let Ok(obj) = self.get_object(arg_values[2]) {
                                    match &obj.payload {
                                        ObjectPayload::Bundle(map) => {
                                            BundleValue::Bundle(map.clone())
                                        }
                                        ObjectPayload::Intent { .. }
                                        | ObjectPayload::ComponentName { .. }
                                        | ObjectPayload::Uri { .. } => {
                                            BundleValue::Parcelable(arg_values[2])
                                        }
                                        ObjectPayload::ArrayList(_)
                                        | ObjectPayload::HashMap(_) => {
                                            BundleValue::Serializable(arg_values[2])
                                        }
                                        _ => BundleValue::Int(arg_values[2] as i32),
                                    }
                                } else {
                                    BundleValue::Int(arg_values[2] as i32)
                                }
                            } else {
                                BundleValue::Int(arg_values[2] as i32)
                            }
                        }
                    };
                    self.bundle_insert_value(receiver_id, key, val_bundle)?;
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "putStringArrayListExtra" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Intent.putStringArrayListExtra")));
                    }
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let list_id = arg_values[2];
                    if list_id == 0 {
                        self.bundle_insert_value(receiver_id, key, BundleValue::Parcelable(0))?;
                    } else {
                        let strings = self.extract_string_array_list(list_id)?;
                        self.bundle_insert_value(
                            receiver_id,
                            key,
                            BundleValue::StringArrayList(strings),
                        )?;
                    }
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "getStringArrayListExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Intent.getStringArrayListExtra")));
                    }
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let list_id = self.resolve_bundle_string_array_list(val)?;
                    self.last_return_value = list_id;
                    self.last_return_string = None;
                    Ok(list_id)
                }
                "getStringExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::String(s)) => Some(s),
                        _ => None,
                    };
                    match val {
                        Some(s) => {
                            let id = self.allocate_string(&s)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(s);
                            Ok(id)
                        }
                        None => {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                }
                "getIntExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let default_val = arg_values.get(2).copied().unwrap_or(0);
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Int(v)) => v as u32,
                        _ => default_val,
                    };
                    self.last_return_value = val;
                    self.last_return_string = None;
                    Ok(val)
                }
                "getBooleanExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let default_val = arg_values.get(2).copied().unwrap_or(0) != 0;
                    let b = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Boolean(v)) => v,
                        _ => default_val,
                    };
                    let res = if b { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "getLongExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let def_lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                    let def_hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                    let default_val = ((def_hi << 32) | def_lo) as i64;
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Long(v)) => v,
                        _ => default_val,
                    };
                    let lo = (val as u64 & 0xFFFF_FFFF) as u32;
                    let hi = ((val as u64 >> 32) & 0xFFFF_FFFF) as u32;
                    self.last_return_value = lo;
                    self.last_return_wide_hi = hi;
                    self.last_return_string = None;
                    Ok(lo)
                }
                "getFloatExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let default_val = arg_values.get(2).copied().unwrap_or(0);
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Float(bits)) => bits,
                        _ => default_val,
                    };
                    self.last_return_value = val;
                    self.last_return_string = None;
                    Ok(val)
                }
                "getParcelableExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let obj_id = self.resolve_bundle_parcelable(val)?;
                    self.last_return_value = obj_id;
                    self.last_return_string = None;
                    Ok(obj_id)
                }
                "getSerializableExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let obj_id = self.resolve_bundle_serializable(val)?;
                    self.last_return_value = obj_id;
                    self.last_return_string = self.get_string_payload(obj_id);
                    Ok(obj_id)
                }
                "getBundleExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let b_id = self.resolve_bundle_subbundle(val)?;
                    self.last_return_value = b_id;
                    self.last_return_string = None;
                    Ok(b_id)
                }
                "hasExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let res = if self.bundle_contains_key(receiver_id, &key)? { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "removeExtra" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    self.bundle_remove_value(receiver_id, &key)?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "putExtras" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Intent.putExtras")));
                    }
                    let src_id = arg_values[1];
                    if src_id != 0 {
                        let src_extras = self.require_bundle_or_intent_map(src_id)?.clone();
                        let dst = self.require_bundle_or_intent_map_mut(receiver_id)?;
                        for (k, v) in src_extras {
                            dst.insert(k, v);
                        }
                    }
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "replaceExtras" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    if receiver_id == 0 {
                        return Err(self.throw_npe(Some("Null receiver in Intent.replaceExtras")));
                    }
                    let src_id = arg_values[1];
                    let new_map = if src_id != 0 {
                        self.require_bundle_or_intent_map(src_id)?.clone()
                    } else {
                        BTreeMap::new()
                    };
                    *self.require_bundle_or_intent_map_mut(receiver_id)? = new_map;
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "setPackage" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let shadow = arg_registers.get(1).and_then(|&r| self.string_registers.get(r).and_then(|s| s.as_deref()));
                    let pkg = self.resolve_string_arg(dex, arg_values[1], shadow);
                    if let Ok(obj) = self.get_object_mut(receiver_id) {
                        if let ObjectPayload::Intent { package_name, .. } = &mut obj.payload {
                            *package_name = pkg;
                        }
                    }
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "getPackage" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let pkg = match &self.get_object(arg_values[0])?.payload {
                        ObjectPayload::Intent { package_name, .. } => package_name.clone(),
                        _ => None,
                    };
                    match pkg {
                        Some(p) => {
                            let id = self.allocate_string(&p)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(p);
                            Ok(id)
                        }
                        None => {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                }
                "setClassName" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let s1 = arg_registers.get(1).and_then(|&r| self.string_registers.get(r).and_then(|s| s.as_deref()));
                    let pkg = self.resolve_string_arg(dex, arg_values[1], s1);
                    let s2 = arg_registers.get(2).and_then(|&r| self.string_registers.get(r).and_then(|s| s.as_deref()));
                    let cls = self.resolve_string_arg(dex, arg_values[2], s2);
                    if let Ok(obj) = self.get_object_mut(receiver_id) {
                        if let ObjectPayload::Intent { package_name, component, .. } = &mut obj.payload {
                            if let Some(p) = pkg {
                                *package_name = Some(p);
                            }
                            *component = cls;
                        }
                    }
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "setComponent" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let cn_id = arg_values[1];
                    let (pkg, cls) = if cn_id != 0 {
                        match &self.get_object(cn_id)?.payload {
                            ObjectPayload::ComponentName { package_name, class_name } => {
                                (Some(package_name.clone()), Some(class_name.clone()))
                            }
                            _ => (None, None),
                        }
                    } else {
                        (None, None)
                    };
                    if let Ok(obj) = self.get_object_mut(receiver_id) {
                        if let ObjectPayload::Intent { package_name, component, .. } = &mut obj.payload {
                            *package_name = pkg;
                            *component = cls;
                        }
                    }
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "setData" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let uri_str = self.extract_uri_string(dex, arg_registers.get(1).copied(), arg_values[1]);
                    if let Ok(obj) = self.get_object_mut(receiver_id) {
                        if let ObjectPayload::Intent { data_uri, .. } = &mut obj.payload {
                            *data_uri = uri_str;
                        }
                    }
                    self.last_return_value = receiver_id;
                    self.last_return_string = None;
                    Ok(receiver_id)
                }
                "getExtras" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let extras_clone = if let Ok(obj) = self.get_object(receiver_id) {
                        match &obj.payload {
                            ObjectPayload::Intent { extras, .. } => extras.clone(),
                            _ => BTreeMap::new(),
                        }
                    } else {
                        BTreeMap::new()
                    };
                    let b_id = self.allocate_object("Landroid/os/Bundle;")?;
                    if let Ok(b_obj) = self.get_object_mut(b_id) {
                        b_obj.payload = ObjectPayload::Bundle(extras_clone);
                    }
                    self.last_return_value = b_id;
                    self.last_return_string = None;
                    Ok(b_id)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            }
    }

    pub(super) fn dispatch_bundle_method(
        &mut self,
        dex: &DexPackage,
        method_name: &str,
        arg_registers: &[usize],
        arg_values: &[u32],
    ) -> Result<u32, DalvikVmError> {
            match method_name {
                "<init>" => {
                    if !arg_values.is_empty() {
                        let receiver_id = arg_values[0];
                        let initial_map = if arg_values.len() >= 2 && arg_values[1] != 0 {
                            match &self.get_object(arg_values[1])?.payload {
                                ObjectPayload::Bundle(m) => m.clone(),
                                _ => BTreeMap::new(),
                            }
                        } else {
                            BTreeMap::new()
                        };
                        if let Ok(obj) = self.get_object_mut(receiver_id) {
                            obj.payload = ObjectPayload::Bundle(initial_map);
                        }
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "putString" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    if let Some(val) = self.resolve_arg_string(dex, arg_registers, arg_values, 2)
                    {
                        self.bundle_insert_value(receiver_id, key, BundleValue::String(val))?;
                    } else if arg_values[2] == 0 {
                        self.bundle_insert_value(receiver_id, key, BundleValue::Parcelable(0))?;
                    } else {
                        self.bundle_insert_value(
                            receiver_id,
                            key,
                            BundleValue::String(String::new()),
                        )?;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getString" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::String(s)) => Some(s),
                        _ if arg_values.len() >= 3 => {
                            self.resolve_arg_string(dex, arg_registers, arg_values, 2)
                        }
                        _ => None,
                    };
                    match val {
                        Some(s) => {
                            let id = self.allocate_string(&s)?;
                            self.last_return_value = id;
                            self.last_return_string = Some(s);
                            Ok(id)
                        }
                        None => {
                            self.last_return_value = 0;
                            self.last_return_string = None;
                            Ok(0)
                        }
                    }
                }
                "putInt" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = arg_values[2] as i32;
                    self.bundle_insert_value(receiver_id, key, BundleValue::Int(val))?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getInt" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let default_val = arg_values.get(2).copied().unwrap_or(0);
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Int(v)) => v as u32,
                        _ => default_val,
                    };
                    self.last_return_value = val;
                    self.last_return_string = None;
                    Ok(val)
                }
                "putBoolean" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = arg_values[2] != 0;
                    self.bundle_insert_value(receiver_id, key, BundleValue::Boolean(val))?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getBoolean" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let default_val = arg_values.get(2).copied().unwrap_or(0) != 0;
                    let b = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Boolean(v)) => v,
                        _ => default_val,
                    };
                    let res = if b { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "putLong" => {
                    if arg_values.len() < 4 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let lo = arg_values[2] as u64;
                    let hi = arg_values[3] as u64;
                    let val = ((hi << 32) | lo) as i64;
                    self.bundle_insert_value(receiver_id, key, BundleValue::Long(val))?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getLong" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let def_lo = arg_values.get(2).copied().unwrap_or(0) as u64;
                    let def_hi = arg_values.get(3).copied().unwrap_or(0) as u64;
                    let default_val = ((def_hi << 32) | def_lo) as i64;
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Long(v)) => v,
                        _ => default_val,
                    };
                    let lo = (val as u64 & 0xFFFF_FFFF) as u32;
                    let hi = ((val as u64 >> 32) & 0xFFFF_FFFF) as u32;
                    self.last_return_value = lo;
                    self.last_return_wide_hi = hi;
                    self.last_return_string = None;
                    Ok(lo)
                }
                "putFloat" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let bits = arg_values[2];
                    self.bundle_insert_value(receiver_id, key, BundleValue::Float(bits))?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getFloat" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let default_val = arg_values.get(2).copied().unwrap_or(0);
                    let val = match self.bundle_get_value(receiver_id, &key)? {
                        Some(BundleValue::Float(bits)) => bits,
                        _ => default_val,
                    };
                    self.last_return_value = val;
                    self.last_return_string = None;
                    Ok(val)
                }
                "putStringArrayList" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let list_id = arg_values[2];
                    if list_id == 0 {
                        self.bundle_insert_value(receiver_id, key, BundleValue::Parcelable(0))?;
                    } else {
                        let strings = self.extract_string_array_list(list_id)?;
                        self.bundle_insert_value(
                            receiver_id,
                            key,
                            BundleValue::StringArrayList(strings),
                        )?;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getStringArrayList" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let list_id = self.resolve_bundle_string_array_list(val)?;
                    self.last_return_value = list_id;
                    self.last_return_string = None;
                    Ok(list_id)
                }
                "putParcelable" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let obj_id = arg_values[2];
                    if obj_id != 0 {
                        self.get_object(obj_id)?;
                    }
                    self.bundle_insert_value(
                        receiver_id,
                        key,
                        BundleValue::Parcelable(obj_id),
                    )?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getParcelable" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let obj_id = self.resolve_bundle_parcelable(val)?;
                    self.last_return_value = obj_id;
                    self.last_return_string = None;
                    Ok(obj_id)
                }
                "putSerializable" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let obj_id = arg_values[2];
                    if obj_id != 0 {
                        self.get_object(obj_id)?;
                    }
                    self.bundle_insert_value(
                        receiver_id,
                        key,
                        BundleValue::Serializable(obj_id),
                    )?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getSerializable" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let obj_id = self.resolve_bundle_serializable(val)?;
                    self.last_return_value = obj_id;
                    self.last_return_string = self.get_string_payload(obj_id);
                    Ok(obj_id)
                }
                "putBundle" => {
                    if arg_values.len() < 3 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let sub_id = arg_values[2];
                    if sub_id == 0 {
                        self.bundle_insert_value(receiver_id, key, BundleValue::Parcelable(0))?;
                    } else {
                        let sub_map = match &self.get_object(sub_id)?.payload {
                            ObjectPayload::Bundle(m) => m.clone(),
                            _ => return Err(DalvikVmError::InvalidBytecode),
                        };
                        self.bundle_insert_value(
                            receiver_id,
                            key,
                            BundleValue::Bundle(sub_map),
                        )?;
                    }
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "getBundle" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let val = self.bundle_get_value(receiver_id, &key)?;
                    let b_id = self.resolve_bundle_subbundle(val)?;
                    self.last_return_value = b_id;
                    self.last_return_string = None;
                    Ok(b_id)
                }
                "containsKey" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    let res = if self.bundle_contains_key(receiver_id, &key)? { 1 } else { 0 };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "remove" => {
                    if arg_values.len() < 2 {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let key = self
                        .resolve_arg_string(dex, arg_registers, arg_values, 1)
                        .unwrap_or_default();
                    self.bundle_remove_value(receiver_id, &key)?;
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                "isEmpty" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let res = if self.require_bundle_or_intent_map(receiver_id)?.is_empty() {
                        1
                    } else {
                        0
                    };
                    self.last_return_value = res;
                    self.last_return_string = None;
                    Ok(res)
                }
                "size" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    let len = self.require_bundle_or_intent_map(receiver_id)?.len() as u32;
                    self.last_return_value = len;
                    self.last_return_string = None;
                    Ok(len)
                }
                "clear" => {
                    if arg_values.is_empty() {
                        return Err(DalvikVmError::InvalidBytecode);
                    }
                    let receiver_id = arg_values[0];
                    self.require_bundle_or_intent_map_mut(receiver_id)?.clear();
                    self.last_return_value = 0;
                    self.last_return_string = None;
                    Ok(0)
                }
                _ => Err(DalvikVmError::UnsupportedFrameworkApi),
            }
    }
}
