# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


# WHY the paths moved (ACR-05): the APK attestation and Binder authorization
# invariants used to be pinned against copies inside the kernel's Ring-0
# `compat::android` tree (`apk.rs` / `binder.rs`). Those copies were
# unreachable -- no kernel path ever called into them -- and were removed as
# dead code; the kernel keeps only the APK signing verifier (see
# test_android_ring3_acceptance.py). The pins below name the live Ring-3
# implementations instead: crates/interos-android-format/src/apk.rs for
# attestation and crates/interos-acr/src/binder.rs for Binder mediation.

def test_android_guest_uses_real_framework_vm_boundary():
    script = read("qemu/launch_android_compat.ps1")
    assert "INTEROS_ANDROID_KERNEL" in script
    assert "INTEROS_ANDROID_RAMDISK" in script
    assert "INTEROS_ANDROID_SYSTEM" in script
    assert "INTEROS_ANDROID_DATA" in script
    assert '"-device", "virtio-vga,xres=720,yres=1440"' in script
    assert '"-device", "qemu-xhci,id=android-xhci"' in script
    assert '"-device", "usb-tablet,bus=android-xhci.0"' in script
    assert '"-device", "virtio-net-pci,netdev=android-net"' in script


def test_android_apk_attestation_is_fail_closed():
    apk = read("crates/interos-android-format/src/apk.rs")
    assert "if !self.is_signed" in apk
    assert "AcrAuditStatus::AttestationFailed" in apk


def test_android_binder_authorization_is_target_bound():
    binder = read("crates/interos-acr/src/binder.rs")
    assert "binder_service_object" in binder
    assert "authorize_object(CapabilityType::IpcSend" in binder
    assert "pub const MAX_PARCEL_CAPACITY: usize = 64 * 1024;" in binder
    assert "transaction.data.len() > MAX_PARCEL_CAPACITY" in binder
