// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! `java.text.DecimalFormat`, `java.text.DecimalFormatSymbols`, and `Locale`
//! formatting state & helpers for [`DalvikVmState`](crate::runtime::DalvikVmState).

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::runtime::{soft_floor, BundleValue, DalvikVmError, DalvikVmState, ObjectPayload};

impl DalvikVmState {
    pub(crate) fn build_decimal_symbols_map(
        &self,
        locale_id: Option<u32>,
    ) -> BTreeMap<String, BundleValue> {
        let lang = locale_id
            .and_then(|id| self.get_object(id).ok())
            .and_then(|o| match &o.payload {
                ObjectPayload::Locale { language, .. } => Some(language.clone()),
                _ => None,
            })
            .unwrap_or_default();
        let (decimal, grouping) = match lang.as_str() {
            "fr" => (',', '\u{00A0}'),
            "de" | "es" | "it" | "pt" | "nl" | "ru" | "pl" | "tr" => (',', '.'),
            _ => ('.', ','),
        };
        let mut m = BTreeMap::new();
        m.insert(String::from("decimal"), BundleValue::Int(decimal as i32));
        m.insert(String::from("grouping"), BundleValue::Int(grouping as i32));
        m.insert(String::from("zero"), BundleValue::Int('0' as i32));
        m.insert(String::from("minus"), BundleValue::Int('-' as i32));
        m.insert(String::from("percent"), BundleValue::Int('%' as i32));
        m.insert(String::from("infinity"), BundleValue::String(String::from("∞")));
        m.insert(String::from("nan"), BundleValue::String(String::from("NaN")));
        m.insert(String::from("currency"), BundleValue::String(String::from("$")));
        m
    }

    pub(crate) fn allocate_decimal_format_symbols(
        &mut self,
        locale_id: Option<u32>,
    ) -> Result<u32, DalvikVmError> {
        let m = self.build_decimal_symbols_map(locale_id);
        let obj_id = self.allocate_object("Ljava/text/DecimalFormatSymbols;")?;
        if let Ok(obj) = self.get_object_mut(obj_id) {
            obj.payload = ObjectPayload::Bundle(m);
        }
        Ok(obj_id)
    }

    pub(crate) fn apply_decimal_pattern_to_bundle(
        pat: &str,
        m: &mut BTreeMap<String, BundleValue>,
    ) {
        let pos_pat = pat.split(';').next().unwrap_or(pat);
        let multiplier = if pos_pat.contains('%') { 100 } else { 1 };
        let clean: String = pos_pat
            .chars()
            .filter(|c| matches!(c, '0' | '#' | '.' | ','))
            .collect();
        let (int_part, frac_part) = match clean.split_once('.') {
            Some((a, b)) => (a, b),
            None => (clean.as_str(), ""),
        };
        let grouping_used = int_part.contains(',');
        let grouping_size = if grouping_used {
            let after_last_comma = int_part.rsplit(',').next().unwrap_or("");
            let count = after_last_comma.chars().filter(|c| *c == '0' || *c == '#').count();
            if count > 0 { count as i32 } else { 3 }
        } else {
            3
        };
        let min_int = int_part.chars().filter(|c| *c == '0').count().max(1) as i32;
        let min_frac = frac_part.chars().filter(|c| *c == '0').count() as i32;
        let max_frac = frac_part.chars().filter(|c| *c == '0' || *c == '#').count() as i32;
        m.insert(String::from("grouping_used"), BundleValue::Boolean(grouping_used));
        m.insert(String::from("grouping_size"), BundleValue::Int(grouping_size));
        m.insert(String::from("min_int"), BundleValue::Int(min_int));
        m.insert(String::from("min_frac"), BundleValue::Int(min_frac));
        m.insert(String::from("max_frac"), BundleValue::Int(max_frac));
        m.insert(String::from("multiplier"), BundleValue::Int(multiplier));
        m.insert(String::from("pattern"), BundleValue::String(String::from(pat)));
    }

    pub(crate) fn format_decimal_f64(&self, receiver: u32, raw_val: f64) -> String {
        let mut sym_id = 0u32;
        let mut min_frac = 0usize;
        let mut max_frac = 3usize;
        let mut min_int = 1usize;
        let mut grouping_used = true;
        let mut grouping_size = 3usize;
        let mut rounding_mode = 6i32;
        let mut multiplier = 1i32;
        if let Ok(obj) = self.get_object(receiver) {
            if let ObjectPayload::Bundle(m) = &obj.payload {
                if let Some(BundleValue::Int(v)) = m.get("symbols_id") {
                    sym_id = (*v).max(0) as u32;
                }
                if let Some(BundleValue::Int(v)) = m.get("min_frac") {
                    min_frac = (*v).clamp(0, 12) as usize;
                }
                if let Some(BundleValue::Int(v)) = m.get("max_frac") {
                    max_frac = (*v).clamp(0, 12) as usize;
                }
                if let Some(BundleValue::Int(v)) = m.get("min_int") {
                    min_int = (*v).clamp(0, 16) as usize;
                }
                if let Some(BundleValue::Boolean(b)) = m.get("grouping_used") {
                    grouping_used = *b;
                }
                if let Some(BundleValue::Int(v)) = m.get("grouping_size") {
                    grouping_size = (*v).clamp(1, 9) as usize;
                }
                if let Some(BundleValue::Int(v)) = m.get("rounding_mode") {
                    rounding_mode = *v;
                }
                if let Some(BundleValue::Int(v)) = m.get("multiplier") {
                    multiplier = *v;
                }
            }
        }
        if max_frac < min_frac {
            max_frac = min_frac;
        }
        let mut decimal_ch = '.';
        let mut grouping_ch = ',';
        let mut zero_ch = '0';
        let mut minus_ch = '-';
        let mut percent_ch = '%';
        let mut inf_s = String::from("∞");
        let mut nan_s = String::from("NaN");
        if sym_id != 0 {
            if let Ok(sobj) = self.get_object(sym_id) {
                if let ObjectPayload::Bundle(sm) = &sobj.payload {
                    if let Some(BundleValue::Int(c)) = sm.get("decimal") {
                        if let Some(ch) = char::from_u32(*c as u32) { decimal_ch = ch; }
                    }
                    if let Some(BundleValue::Int(c)) = sm.get("grouping") {
                        if let Some(ch) = char::from_u32(*c as u32) { grouping_ch = ch; }
                    }
                    if let Some(BundleValue::Int(c)) = sm.get("zero") {
                        if let Some(ch) = char::from_u32(*c as u32) { zero_ch = ch; }
                    }
                    if let Some(BundleValue::Int(c)) = sm.get("minus") {
                        if let Some(ch) = char::from_u32(*c as u32) { minus_ch = ch; }
                    }
                    if let Some(BundleValue::Int(c)) = sm.get("percent") {
                        if let Some(ch) = char::from_u32(*c as u32) { percent_ch = ch; }
                    }
                    if let Some(BundleValue::String(s)) = sm.get("infinity") {
                        inf_s = s.clone();
                    }
                    if let Some(BundleValue::String(s)) = sm.get("nan") {
                        nan_s = s.clone();
                    }
                }
            }
        }
        let val = raw_val * (multiplier as f64);
        if val.is_nan() {
            return nan_s;
        }
        let is_neg = val.is_sign_negative() && val != 0.0;
        if val.is_infinite() {
            return if is_neg {
                alloc::format!("{}{}", minus_ch, inf_s)
            } else {
                inf_s
            };
        }
        let abs_v = val.abs();
        let mut pow10 = 1u64;
        for _ in 0..max_frac {
            pow10 = pow10.saturating_mul(10);
        }
        let scaled = abs_v * (pow10 as f64);
        let floor_s = soft_floor(scaled);
        let frac_rem = scaled - floor_s;
        let round_up = match rounding_mode {
            0 => frac_rem > 0.0,                                 // UP
            1 => false,                                          // DOWN
            2 => !is_neg && frac_rem > 0.0,                      // CEILING
            3 => is_neg && frac_rem > 0.0,                       // FLOOR
            4 => frac_rem >= 0.5,                                // HALF_UP
            5 => frac_rem > 0.5,                                 // HALF_DOWN
            _ => {                                               // HALF_EVEN (6)
                if frac_rem > 0.5 {
                    true
                } else if frac_rem < 0.5 {
                    false
                } else {
                    ((floor_s as u64) & 1) == 1
                }
            }
        };
        let rounded_units = (floor_s as u64).saturating_add(u64::from(round_up));
        let int_units = rounded_units / pow10;
        let frac_units = rounded_units % pow10;
        let mut int_digits = alloc::format!("{}", int_units);
        while int_digits.len() < min_int {
            int_digits.insert(0, '0');
        }
        let mut grouped_int = String::new();
        if grouping_used && int_digits.len() > grouping_size {
            let len = int_digits.len();
            for (idx, ch) in int_digits.chars().enumerate() {
                if idx > 0 && (len - idx) % grouping_size == 0 {
                    grouped_int.push(grouping_ch);
                }
                grouped_int.push(ch);
            }
        } else {
            grouped_int = int_digits;
        }
        let mut out = String::new();
        if is_neg && rounded_units > 0 {
            out.push(minus_ch);
        }
        let map_digit = |c: char| -> char {
            if zero_ch != '0' && c.is_ascii_digit() {
                char::from_u32((zero_ch as u32) + ((c as u32) - ('0' as u32))).unwrap_or(c)
            } else {
                c
            }
        };
        for c in grouped_int.chars() {
            out.push(map_digit(c));
        }
        if max_frac > 0 {
            let mut frac_str = alloc::format!("{:0width$}", frac_units, width = max_frac);
            while frac_str.len() > min_frac && frac_str.ends_with('0') {
                frac_str.pop();
            }
            if !frac_str.is_empty() {
                out.push(decimal_ch);
                for c in frac_str.chars() {
                    out.push(map_digit(c));
                }
            }
        }
        if multiplier == 100 {
            out.push(percent_ch);
        }
        out
    }
}
