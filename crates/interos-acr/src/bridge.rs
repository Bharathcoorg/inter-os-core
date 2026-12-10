// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android Compatibility Runtime (ACR) Cross-Zone Intent Bridge
//!
//! Provides bidirectional intent translation between isolated Android guest workloads
//! and native Inter OS sovereign intents while strictly preventing
//! cross-zone filesystem leakage and ambient capability escalation.

/// Android Intent Representation
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidIntent<'a> {
    pub action: &'a str,
    pub data_uri: &'a str,
}

impl<'a> AndroidIntent<'a> {
    pub const fn new(action: &'a str, data_uri: &'a str) -> Self {
        Self { action, data_uri }
    }
}

/// Bridge Errors
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AndroidBridgeError {
    SecurityViolation,
    UnsupportedAction,
    MalformedUri,
}

/// Sovereign Intent Mapping Result
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SovereignIntent {
    PaymentCheckout(&'static str),
    TelephonyDial(&'static str),
    BrowserUrl(&'static str),
    SecureShare(&'static str),
}

/// Cross-Zone Intent Translation Engine
pub struct AndroidIntentBridge;

impl AndroidIntentBridge {
    // Validate the authority before handing a web URI across the guest boundary.
    // Keep percent escapes and user-info out of the authority to avoid divergent
    // interpretations by the bridge and the native browser.
    fn valid_web_authority(uri: &str) -> bool {
        let Some(rest) = uri.strip_prefix("https://").or_else(|| uri.strip_prefix("http://")) else {
            return false;
        };
        if uri.chars().any(char::is_whitespace) { return false; }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') || authority.contains('%') {
            return false;
        }
        let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
            let Some((address, suffix)) = ip.split_once(']') else { return false; };
            if address.parse::<core::net::Ipv6Addr>().is_err() { return false; }
            let port = if suffix.is_empty() { None } else {
                let Some(port) = suffix.strip_prefix(':') else { return false; };
                Some(port)
            };
            (address, port)
        } else {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                || host.trim_end_matches('.').split('.').any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-')) {
                return false;
            }
            (host, port)
        };
        !host.is_empty() && port.map_or(true, |p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0))
    }

    /// Translates an incoming Android Intent into a verified sovereign action string.
    pub fn translate_intent(intent: &AndroidIntent) -> Result<&'static str, AndroidBridgeError> {
        // Reject host-file and provider references regardless of scheme case.
        // Do not decode or forward opaque file paths through this bridge.
        let uri = intent.data_uri.as_bytes();
        if uri.windows(7).any(|w| w.eq_ignore_ascii_case(b"file://"))
            || uri.windows(10).any(|w| w.eq_ignore_ascii_case(b"content://"))
            || uri.windows(11).any(|w| w.eq_ignore_ascii_case(b"policy.json"))
            || uri.windows(2).any(|w| w == b"..")
            || uri.iter().any(|b| b.is_ascii_control() || *b == b'\\')
        {
            return Err(AndroidBridgeError::SecurityViolation);
        }

        match intent.action {
            "android.intent.action.VIEW" => {
                if intent.data_uri.starts_with("upi://pay?")
                    && intent.data_uri.len() > "upi://pay?".len()
                {
                    Ok("INTENT_PAY")
                } else if intent.data_uri.starts_with("http://") || intent.data_uri.starts_with("https://") {
                    if !Self::valid_web_authority(intent.data_uri) { return Err(AndroidBridgeError::MalformedUri); }
                    Ok("INTENT_BROWSER_URL")
                } else if intent.data_uri.starts_with("geo:") {
                    if intent.data_uri.len() == "geo:".len() { return Err(AndroidBridgeError::MalformedUri); }
                    Ok("INTENT_MAPS_VIEW")
                } else {
                    Err(AndroidBridgeError::UnsupportedAction)
                }
            }
            "android.intent.action.DIAL" | "android.intent.action.CALL" => {
                if intent.action == "android.intent.action.CALL" && intent.data_uri.is_empty() {
                    return Err(AndroidBridgeError::MalformedUri);
                }
                if !intent.data_uri.is_empty() {
                    let num = if let Some(tel) = intent.data_uri.strip_prefix("tel:") {
                        tel
                    } else {
                        return Err(AndroidBridgeError::MalformedUri);
                    };
                    if !num.bytes().any(|b| b.is_ascii_digit()) || !num.chars().all(|c| c.is_ascii_digit() || c == '+' || c == '-' || c == '*' || c == '#') {
                        return Err(AndroidBridgeError::MalformedUri);
                    }
                }
                Ok("INTENT_TELEPHONY_DIAL")
            }
            "android.intent.action.SEND" => {
                Ok("INTENT_SHARE_PAYLOAD")
            }
            "android.media.action.IMAGE_CAPTURE" => {
                Ok("INTENT_CAMERA_CAPTURE")
            }
            _ => Err(AndroidBridgeError::UnsupportedAction),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_intent_view_browser_pay_maps() {
        let i_pay = AndroidIntent::new("android.intent.action.VIEW", "upi://pay?pa=merchant@bank");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_pay), Ok("INTENT_PAY"));

        let i_url = AndroidIntent::new("android.intent.action.VIEW", "https://interos.org/docs");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_url), Ok("INTENT_BROWSER_URL"));

        let i_geo = AndroidIntent::new("android.intent.action.VIEW", "geo:37.7749,-122.4194");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_geo), Ok("INTENT_MAPS_VIEW"));

        let i_def = AndroidIntent::new("android.intent.action.VIEW", "custom://item");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_def), Err(AndroidBridgeError::UnsupportedAction));

        let web_payment = AndroidIntent::new("android.intent.action.VIEW", "https://example.com/payment");
        assert_eq!(AndroidIntentBridge::translate_intent(&web_payment), Ok("INTENT_BROWSER_URL"));

        let bad_upi = AndroidIntent::new("android.intent.action.VIEW", "upi://unrecognised");
        assert_eq!(AndroidIntentBridge::translate_intent(&bad_upi), Err(AndroidBridgeError::UnsupportedAction));
    }

    #[test]
    fn test_intent_dial_call_send() {
        let i_dial = AndroidIntent::new("android.intent.action.DIAL", "tel:+15551234");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_dial), Ok("INTENT_TELEPHONY_DIAL"));

        let i_call = AndroidIntent::new("android.intent.action.CALL", "tel:+15551234");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_call), Ok("INTENT_TELEPHONY_DIAL"));

        let i_send = AndroidIntent::new("android.intent.action.SEND", "text/plain");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_send), Ok("INTENT_SHARE_PAYLOAD"));

        let i_camera = AndroidIntent::new("android.media.action.IMAGE_CAPTURE", "");
        assert_eq!(AndroidIntentBridge::translate_intent(&i_camera), Ok("INTENT_CAMERA_CAPTURE"));

        // Malformed URI for DIAL
        let bad_dial = AndroidIntent::new("android.intent.action.DIAL", "http://evil.com");
        assert_eq!(AndroidIntentBridge::translate_intent(&bad_dial), Err(AndroidBridgeError::MalformedUri));

        let bad_chars = AndroidIntent::new("android.intent.action.DIAL", "tel:123abc456");
        assert_eq!(AndroidIntentBridge::translate_intent(&bad_chars), Err(AndroidBridgeError::MalformedUri));
    }

    #[test]
    fn test_intent_security_violations_rejected() {
        let bad_file = AndroidIntent::new("android.intent.action.VIEW", "file:///system/etc/policy.json");
        assert_eq!(AndroidIntentBridge::translate_intent(&bad_file), Err(AndroidBridgeError::SecurityViolation));

        let bad_content = AndroidIntent::new("android.intent.action.VIEW", "content://com.android.providers/contacts");
        assert_eq!(AndroidIntentBridge::translate_intent(&bad_content), Err(AndroidBridgeError::SecurityViolation));

        let mixed_case = AndroidIntent::new("android.intent.action.VIEW", "FiLe:///private");
        assert_eq!(AndroidIntentBridge::translate_intent(&mixed_case), Err(AndroidBridgeError::SecurityViolation));

        let bad_traversal = AndroidIntent::new("android.intent.action.VIEW", "https://example.com/../../etc/passwd");
        assert_eq!(AndroidIntentBridge::translate_intent(&bad_traversal), Err(AndroidBridgeError::SecurityViolation));
    }

    #[test]
    fn cross_zone_web_intents_require_unambiguous_authorities() {
        for uri in ["https://", "https:///path", "https://user@example.com", "https://%65xample.com", "https://example.com:bad", "https://example.com:0", "https://example.com/a b", "https://[broken]/"] {
            assert_eq!(AndroidIntentBridge::translate_intent(&AndroidIntent::new("android.intent.action.VIEW", uri)), Err(AndroidBridgeError::MalformedUri));
        }
        for uri in ["https://example.com:443/docs", "http://[::1]:8080/", "https://example.com?q=1"] {
            assert_eq!(AndroidIntentBridge::translate_intent(&AndroidIntent::new("android.intent.action.VIEW", uri)), Ok("INTENT_BROWSER_URL"));
        }
        assert_eq!(AndroidIntentBridge::translate_intent(&AndroidIntent::new("android.intent.action.CALL", "")), Err(AndroidBridgeError::MalformedUri));
        assert_eq!(AndroidIntentBridge::translate_intent(&AndroidIntent::new("android.intent.action.DIAL", "tel:+++")), Err(AndroidBridgeError::MalformedUri));
    }

    #[test]
    fn test_intent_unsupported_action_fails_closed() {
        let unknown = AndroidIntent::new("com.malicious.ACTION_TAKEOVER", "");
        assert_eq!(AndroidIntentBridge::translate_intent(&unknown), Err(AndroidBridgeError::UnsupportedAction));
    }
}
