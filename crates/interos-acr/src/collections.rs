// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Java collection key representation and `HashMap` key resolution helpers
//! for [`DalvikVmState`].

use alloc::string::String;
use alloc::vec::Vec;
use interos_android_format::dex::DexPackage;

use crate::runtime::{ComponentHost, DalvikVmError, DalvikVmState, ObjectPayload};

/// Type-safe key for `java.util.HashMap` / `Map` entries that preserves
/// Java `equals`/`hashCode` semantics without stringifying object IDs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum JavaMapKey {
    Null,
    String(String),
    Boolean(bool),
    Int(i32),
    Long(i64),
    Float(u32),
    Double(u64),
    Class(String),
    Object(u32),
    Custom { hash: u32, obj_id: u32 },
}

impl JavaMapKey {
    pub(crate) fn estimated_size_bytes(&self) -> usize {
        match self {
            JavaMapKey::String(s) | JavaMapKey::Class(s) => s.len() + 24,
            _ => 24,
        }
    }
}

impl DalvikVmState {
    pub(crate) fn resolve_map_key(
        &self,
        dex: &DexPackage,
        arg_registers: &[usize],
        arg_values: &[u32],
        arg_idx: usize,
    ) -> JavaMapKey {
        let Some(&val) = arg_values.get(arg_idx) else {
            return JavaMapKey::Null;
        };
        if val == 0 {
            return JavaMapKey::Null;
        }
        if let Ok(obj) = self.get_object(val) {
            return match &obj.payload {
                ObjectPayload::String(s) => JavaMapKey::String(s.clone()),
                ObjectPayload::BoxedBoolean(b) => JavaMapKey::Boolean(*b),
                ObjectPayload::BoxedInteger(i) => JavaMapKey::Int(*i),
                ObjectPayload::BoxedLong(l) => JavaMapKey::Long(*l),
                ObjectPayload::BoxedFloat(f) => JavaMapKey::Float(*f),
                ObjectPayload::BoxedDouble(d) => JavaMapKey::Double(*d),
                ObjectPayload::Class { descriptor } => JavaMapKey::Class(descriptor.clone()),
                _ => JavaMapKey::Object(val),
            };
        }
        let shadow = arg_registers
            .get(arg_idx)
            .and_then(|&r| self.string_registers.get(r))
            .and_then(|o| o.as_deref());
        if let Some(s) = self.resolve_string_arg(dex, val, shadow) {
            JavaMapKey::String(s)
        } else {
            JavaMapKey::Object(val)
        }
    }

    pub(crate) fn materialize_map_key(&mut self, key: &JavaMapKey) -> Result<u32, DalvikVmError> {
        match key {
            JavaMapKey::Null => Ok(0),
            JavaMapKey::String(s) => self.allocate_string(s),
            JavaMapKey::Boolean(b) => {
                let id = self.allocate_object("Ljava/lang/Boolean;")?;
                if let Ok(obj) = self.get_object_mut(id) {
                    obj.payload = ObjectPayload::BoxedBoolean(*b);
                }
                Ok(id)
            }
            JavaMapKey::Int(i) => {
                let id = self.allocate_object("Ljava/lang/Integer;")?;
                if let Ok(obj) = self.get_object_mut(id) {
                    obj.payload = ObjectPayload::BoxedInteger(*i);
                }
                Ok(id)
            }
            JavaMapKey::Long(l) => {
                let id = self.allocate_object("Ljava/lang/Long;")?;
                if let Ok(obj) = self.get_object_mut(id) {
                    obj.payload = ObjectPayload::BoxedLong(*l);
                }
                Ok(id)
            }
            JavaMapKey::Float(f) => {
                let id = self.allocate_object("Ljava/lang/Float;")?;
                if let Ok(obj) = self.get_object_mut(id) {
                    obj.payload = ObjectPayload::BoxedFloat(*f);
                }
                Ok(id)
            }
            JavaMapKey::Double(d) => {
                let id = self.allocate_object("Ljava/lang/Double;")?;
                if let Ok(obj) = self.get_object_mut(id) {
                    obj.payload = ObjectPayload::BoxedDouble(*d);
                }
                Ok(id)
            }
            JavaMapKey::Class(desc) => self.get_or_alloc_class_object(desc),
            JavaMapKey::Object(id) | JavaMapKey::Custom { obj_id: id, .. } => Ok(*id),
        }
    }

    pub(crate) fn resolve_hashmap_key_with_custom<'h>(
        &mut self,
        dex: &DexPackage,
        receiver_id: u32,
        arg_registers: &[usize],
        arg_values: &[u32],
        arg_idx: usize,
        mut host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<JavaMapKey, DalvikVmError> {
        let base = self.resolve_map_key(dex, arg_registers, arg_values, arg_idx);
        let JavaMapKey::Object(id) = base else {
            return Ok(base);
        };
        let Ok(cls) = self.get_object(id).map(|o| o.class_descriptor.clone()) else {
            return Ok(base);
        };
        let has_eq = self.has_dex_method(dex, &cls, "equals", "ZL");
        let has_hc = self.has_dex_method(dex, &cls, "hashCode", "I");
        if !has_eq && !has_hc {
            return Ok(base);
        }
        let h = self.java_object_hash_code(dex, id, host.as_deref_mut())?;
        let candidates: Vec<(u32, u32)> = self
            .get_object(receiver_id)
            .ok()
            .and_then(|o| match &o.payload {
                ObjectPayload::HashMap(map) => Some(
                    map.keys()
                        .filter_map(|k| match k {
                            JavaMapKey::Custom { hash, obj_id } if *hash == h => Some((*hash, *obj_id)),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default();
        for (ch, existing_id) in candidates {
            if self.java_objects_equal(dex, existing_id, id, host.as_deref_mut())? {
                return Ok(JavaMapKey::Custom { hash: ch, obj_id: existing_id });
            }
        }
        Ok(JavaMapKey::Custom { hash: h, obj_id: id })
    }

    pub(crate) fn map_backed_set_parts(&self, set_id: u32) -> Option<(u32, u32)> {
        let object = self.get_object(set_id).ok()?;
        match object.payload {
            ObjectPayload::MapBackedSet { map_id, true_value_id } => {
                Some((map_id, true_value_id))
            }
            _ => None,
        }
    }

    pub(crate) fn map_backed_set_len(&self, map_id: u32) -> Result<usize, DalvikVmError> {
        match &self.get_object(map_id)?.payload {
            ObjectPayload::HashMap(map) => Ok(map.len()),
            _ => Err(DalvikVmError::InvalidBytecode),
        }
    }

    pub(crate) fn map_backed_set_elements(
        &mut self,
        map_id: u32,
    ) -> Result<Vec<u32>, DalvikVmError> {
        let keys: Vec<JavaMapKey> = match &self.get_object(map_id)?.payload {
            ObjectPayload::HashMap(map) => map.keys().cloned().collect(),
            _ => return Err(DalvikVmError::InvalidBytecode),
        };
        let mut elements = Vec::with_capacity(keys.len());
        for key in keys {
            elements.push(self.materialize_map_key(&key)?);
        }
        Ok(elements)
    }

    pub(crate) fn collection_elements(
        &mut self,
        collection_id: u32,
    ) -> Result<Vec<u32>, DalvikVmError> {
        match &self.get_object(collection_id)?.payload {
            ObjectPayload::ArrayList(items) => Ok(items.clone()),
            ObjectPayload::MapBackedSet { map_id, .. } => {
                let map_id = *map_id;
                self.map_backed_set_elements(map_id)
            }
            _ => Err(DalvikVmError::InvalidBytecode),
        }
    }

    fn map_backed_set_key_for_element<'h>(
        &mut self,
        dex: &DexPackage,
        map_id: u32,
        element_id: u32,
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<JavaMapKey, DalvikVmError> {
        let arg_registers = [0usize, 1usize];
        let arg_values = [0u32, element_id];
        self.resolve_hashmap_key_with_custom(
            dex,
            map_id,
            &arg_registers,
            &arg_values,
            1,
            host,
        )
    }

    pub(crate) fn map_backed_set_contains<'h>(
        &mut self,
        dex: &DexPackage,
        map_id: u32,
        element_id: u32,
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<bool, DalvikVmError> {
        let key = self.map_backed_set_key_for_element(dex, map_id, element_id, host)?;
        match &self.get_object(map_id)?.payload {
            ObjectPayload::HashMap(map) => Ok(map.contains_key(&key)),
            _ => Err(DalvikVmError::InvalidBytecode),
        }
    }

    pub(crate) fn map_backed_set_add<'h>(
        &mut self,
        dex: &DexPackage,
        map_id: u32,
        true_value_id: u32,
        element_id: u32,
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<bool, DalvikVmError> {
        let key = self.map_backed_set_key_for_element(dex, map_id, element_id, host)?;
        let object = self.get_object_mut(map_id)?;
        let ObjectPayload::HashMap(map) = &mut object.payload else {
            return Err(DalvikVmError::InvalidBytecode);
        };
        if map.contains_key(&key) {
            return Ok(false);
        }
        map.insert(key, true_value_id);
        Ok(true)
    }

    pub(crate) fn map_backed_set_remove<'h>(
        &mut self,
        dex: &DexPackage,
        map_id: u32,
        element_id: u32,
        host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<bool, DalvikVmError> {
        let key = self.map_backed_set_key_for_element(dex, map_id, element_id, host)?;
        let object = self.get_object_mut(map_id)?;
        let ObjectPayload::HashMap(map) = &mut object.payload else {
            return Err(DalvikVmError::InvalidBytecode);
        };
        Ok(map.remove(&key).is_some())
    }

    pub(crate) fn collection_contains_element<'h>(
        &mut self,
        dex: &DexPackage,
        collection_id: u32,
        element_id: u32,
        mut host: Option<&mut (dyn ComponentHost + 'h)>,
    ) -> Result<bool, DalvikVmError> {
        match &self.get_object(collection_id)?.payload {
            ObjectPayload::ArrayList(items) => {
                let items = items.clone();
                for candidate in items {
                    if candidate == element_id {
                        return Ok(true);
                    }
                    if self
                        .java_objects_equal(dex, candidate, element_id, host.as_deref_mut())?
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            ObjectPayload::MapBackedSet { map_id, .. } => {
                let map_id = *map_id;
                self.map_backed_set_contains(dex, map_id, element_id, host)
            }
            _ => Err(DalvikVmError::InvalidBytecode),
        }
    }
}
