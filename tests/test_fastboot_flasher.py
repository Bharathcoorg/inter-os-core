#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract: Android Boot Image integrity and the Fastboot flashers.

WHAT THIS CONTRACT ASSERTS, AND WHY IT CHANGED
-----------------------------------------------
This test previously asserted that `target/boot.img` and
`target/boot-aarch64.img` existed and carried an `ANDROID!` header. That
contract could only be satisfied while the image generator fabricated its two
payloads, because no real device tree or initramfs exists anywhere in this
repository. Specifically, `tools/mkbootimg/src/main.rs` used to synthesise:

  * a "device tree" as the FDT magic d00dfeed followed by the ASCII text
    `_SOVEREIGN_DEVICE_TREE_BLOB_MOBILE_DEVBOARD_V1`, and
  * a "ramdisk" as the cpio magic 070701 followed by the ASCII text
    `INTER_OS_SOVEREIGN_RAMDISK_CONTAINING_INIT_SETTINGS_TERMINAL_DIALER_RETAIL_APK`,

while writing non-zero `dtb_size` / `ramdisk_size` into the header. So the
container was well-formed, would have flashed to a device without complaint,
carried no real device tree and no real init, and the flasher then reported
"[SUCCESS] ... pipeline verified" after checking only the `ANDROID!` magic.

Asserting the existence of that artifact certified the fabrication. This
contract now asserts the property that actually matters and is actually
guaranteed:

  1. Both flashers REJECT a container whose payloads are not structurally real,
     including the exact magic-plus-ASCII shape that used to be shipped.
  2. Both flashers ACCEPT a structurally valid container, so the check is a real
     discriminator and not a blanket refusal.
  3. The image generator refuses a non-AArch64 kernel, so an x86_64 kernel can
     never be packaged for ARM64 phone hardware again.
  4. The image generator refuses to build when the device tree or ramdisk is
     absent, rather than substituting placeholders.

WHAT THIS CONTRACT ALSO ASSERTS NOW: THE SHELL FLASHER'S SAFETY GATES
---------------------------------------------------------------------
`tools/flash_phone.sh` used to perform the same persistent write as the
PowerShell flasher with none of the gates the PowerShell flasher has. On a
Linux host that made it the one path around the safety layer: `fastboot flash
boot` overwrites the boot partition of a real phone, and nothing in the script
asked the operator whether that was intended, whether exactly one phone was
attached, or whether the phone was the phone they meant.

The cases below drive `tools/flash_phone.sh` with a fake `fastboot` placed
first on PATH, so the destructive command is observable without a device. Every
gate is asserted to run BEFORE any destructive command, and every refusal is
asserted to exit non-zero:

  * MODE=flash refuses without `--allow-persistent-flash`, and refuses before
    it contacts a device at all;
  * MODE=flash refuses unless exactly one device is reported;
  * MODE=flash refuses when `--expected-product` does not match the reported
    product exactly;
  * MODE=flash refuses when the bootloader reports a locked state;
  * MODE=flash refuses unless the operator types `FLASH` exactly;
  * only then does the script issue `fastboot flash boot <image>`.

WHY THE FAKE FASTBOOT AND NOT A REAL DEVICE: the property under test is what
the script decides, not what a phone does. A fake records every invocation, so
a case can prove that a refusal never reached the device -- which is the only
way to tell a gate that refuses *before* the write from one that refuses
afterwards.
"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = 2048

SH_SCRIPT = os.path.join(ROOT, "tools", "flash_phone.sh")
PS1_SCRIPT = os.path.join(ROOT, "tools", "flash_phone.ps1")
MKBOOTIMG_MANIFEST = os.path.join(ROOT, "tools", "mkbootimg", "Cargo.toml")

EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_REFUSED = 3


# --------------------------------------------------------------------------
# Fixture construction
# --------------------------------------------------------------------------
def _pad(data: bytes) -> bytes:
    rem = len(data) % PAGE
    return data if rem == 0 else data + b"\x00" * (PAGE - rem)


def _boot_image(path: str, dtb: bytes, ramdisk: bytes, kernel_size: int = 4096) -> int:
    """Writes an Android boot image v2 container carrying the given payloads."""
    hdr = bytearray(PAGE)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<I", hdr, 8, kernel_size)
    struct.pack_into("<I", hdr, 12, 0x80008000)
    struct.pack_into("<I", hdr, 16, len(ramdisk))
    struct.pack_into("<I", hdr, 20, 0x82000000)
    struct.pack_into("<I", hdr, 24, 0)
    struct.pack_into("<I", hdr, 32, 0x80000100)
    struct.pack_into("<I", hdr, 36, PAGE)
    struct.pack_into("<I", hdr, 40, 2)
    struct.pack_into("<I", hdr, 44, (14 << 25) | (9 << 14) | 2026)
    hdr[48:64] = b"INTER_OS_AARCH64"
    struct.pack_into("<I", hdr, 1600, 1660)
    struct.pack_into("<I", hdr, 1632, len(dtb))
    struct.pack_into("<I", hdr, 1636, 0x80000000)

    img = bytes(hdr) + b"\x00" * kernel_size + _pad(ramdisk) + _pad(dtb)
    with open(path, "wb") as f:
        f.write(img)
    return len(img)


def fabricated_payloads():
    """The exact placeholders the image generator used to synthesise."""
    dtb = bytes([0xD0, 0x0D, 0xFE, 0xED]) + b"_SOVEREIGN_DEVICE_TREE_BLOB_MOBILE_DEVBOARD_V1"
    ramdisk = b"070701_INTER_OS_SOVEREIGN_RAMDISK_CONTAINING_INIT_SETTINGS_TERMINAL_DIALER_RETAIL_APK"
    return dtb, ramdisk


def genuine_payloads():
    """A structurally valid minimal FDT and a real cpio newc archive."""
    hdr_len, struct_len, strings_len = 40, 8, 4
    total = hdr_len + struct_len + strings_len
    dtb = struct.pack(">IIIIIIIIII",
                      0xD00DFEED, total, hdr_len, hdr_len + struct_len,
                      0, 17, 16, 0, strings_len, struct_len)
    dtb += struct.pack(">I", 0x00000001) + b"\x00" * (struct_len - 4)
    dtb += b"\x00" * strings_len

    def newc(name: bytes, filesize: int) -> bytes:
        body = name + b"\x00"
        while (len(body) - 110) % 4 != 0:
            body += b"\x00"
        fields = [0x070701, 1, 0o100644, 0, 0, 1, 0, filesize, 0, 0, 0, 0, len(body), 0]
        return ("070701" + "".join("%08X" % f for f in fields)).encode() + body

    return dtb, newc(b"init", 0) + newc(b"TRAILER!!!", 0)


def _elf(machine: int) -> bytes:
    """A minimal ELF64 header carrying the given e_machine.

    WHY this is built here instead of read from a built kernel: the image
    generator's refusal is decided by two bytes of the ELF header, so the
    refusal can be exercised without a kernel build, and without the case
    quietly disappearing on a host that has never built one.
    """
    ident = bytearray(16)
    ident[0:4] = b"\x7fELF"
    ident[4] = 2  # ELFCLASS64
    ident[5] = 1  # ELFDATA2LSB
    ident[6] = 1  # EV_CURRENT
    header = bytearray(64)
    header[0:16] = ident
    struct.pack_into("<H", header, 16, 3)       # e_type = ET_DYN
    struct.pack_into("<H", header, 18, machine)  # e_machine
    struct.pack_into("<I", header, 20, 1)        # e_version
    return bytes(header)


EM_X86_64 = 62
EM_AARCH64 = 183


def find_bash():
    if os.name == "nt":
        for c in (r"C:\Program Files\Git\bin\bash.exe",
                  r"C:\Program Files\Git\usr\bin\bash.exe"):
            if os.path.exists(c):
                return c
        return None
    for c in ("/bin/bash", "/usr/bin/bash"):
        if os.path.exists(c):
            return c
    return shutil.which("bash")


def find_powershell():
    """The PowerShell host that can drive `tools/flash_phone.ps1`, if any."""
    pwsh = shutil.which("pwsh")
    if pwsh:
        return pwsh
    if os.name == "nt":
        return shutil.which("powershell")
    return None


def _to_shell_path(bash, path):
    """The path as the shell sees it.

    WHY this exists: on Windows the shell is Git Bash, and the script is handed
    a native path. Git Bash resolves a native path for file operations, but the
    fake fastboot is a POSIX script whose arguments are compared literally, so
    both sides of every comparison use the shell's own view of the path.
    """
    if os.name != "nt":
        return path
    r = subprocess.run([bash, "-c", 'cygpath -u "$1"', "cygpath", path],
                       capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip()
    return path


def _shell_path(bash):
    r = subprocess.run([bash, "-c", 'printf "%s" "$PATH"'], capture_output=True, text=True)
    return r.stdout.strip()


# --------------------------------------------------------------------------
# The fake fastboot
# --------------------------------------------------------------------------
FAKE_FASTBOOT = """#!/bin/sh
# Fake fastboot used by the flasher safety-gate contract.
# It answers exactly what the contract needs and records every invocation, so
# a case can assert that a refusal never reached the device.
printf 'CALL\\n' >> "$FAKE_FASTBOOT_LOG"
for a in "$@"; do
    printf 'ARG %s\\n' "$a" >> "$FAKE_FASTBOOT_LOG"
done

case "$1" in
    devices)
        printf 'List of devices attached\\n'
        if [ -f "$FAKE_FASTBOOT_DEVICES" ]; then
            cat "$FAKE_FASTBOOT_DEVICES"
        fi
        ;;
    getvar)
        case "$2" in
            product) printf 'product: %s\\n' "$FAKE_FASTBOOT_PRODUCT" ;;
            unlocked) printf 'unlocked: %s\\n' "$FAKE_FASTBOOT_UNLOCKED" ;;
            *) printf 'getvar:%s FAILED (no such variable)\\n' "$2" ;;
        esac
        ;;
    flash)
        if [ "$FAKE_FASTBOOT_FLASH_FAILS" = "1" ]; then
            printf 'FAILED (remote: "not allowed")\\n' >&2
            exit 1
        fi
        ;;
esac
exit 0
"""


def _fake_calls(log_text):
    """The fake fastboot's recorded invocations, each as its argument list."""
    calls = []
    current = None
    for line in log_text.splitlines():
        if line == "CALL":
            current = []
            calls.append(current)
        elif line.startswith("ARG ") and current is not None:
            current.append(line[4:])
    return calls


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


class Flasher:
    """A `tools/flash_phone.sh` run against a fake fastboot on PATH."""

    def __init__(self, tmp_path, bash, devices=(), product="Pixel 7",
                 unlocked="yes", flash_fails=False, image=None):
        self.bash = bash
        self.tool_dir = tmp_path / "fakebin"
        self.tool_dir.mkdir(exist_ok=True)
        fake = self.tool_dir / "fastboot"
        with open(fake, "w", newline="\n") as f:
            f.write(FAKE_FASTBOOT)
        os.chmod(fake, 0o755)

        self.log = self.tool_dir / "fastboot.log"
        devices_file = self.tool_dir / "devices.txt"
        with open(devices_file, "w", newline="\n") as f:
            for row in devices:
                f.write(row + "\n")

        if image is None:
            image = tmp_path / "boot.img"
            _boot_image(str(image), *genuine_payloads())
        self.image = image

        self.env = dict(os.environ)
        self.env["FAKE_FASTBOOT_LOG"] = _to_shell_path(bash, str(self.log))
        self.env["FAKE_FASTBOOT_DEVICES"] = _to_shell_path(bash, str(devices_file))
        self.env["FAKE_FASTBOOT_PRODUCT"] = product
        self.env["FAKE_FASTBOOT_UNLOCKED"] = unlocked
        self.env["FAKE_FASTBOOT_FLASH_FAILS"] = "1" if flash_fails else "0"
        self.env["PATH"] = (_to_shell_path(bash, str(self.tool_dir))
                            + ":" + _shell_path(bash))
        self.image_arg = _to_shell_path(bash, str(self.image))

    def run(self, *args, confirmation=None, image=True):
        argv = [self.bash, SH_SCRIPT]
        if image:
            argv.append(self.image_arg)
        argv.extend(args)
        return subprocess.run(argv, input=confirmation, capture_output=True,
                              text=True, cwd=ROOT, env=self.env, timeout=120)

    @property
    def calls(self):
        return _fake_calls(_read(self.log))

    def calls_of(self, verb):
        return [c for c in self.calls if c and c[0] == verb]

    @property
    def digest(self):
        with open(self.image, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()


def _require_bash():
    bash = find_bash()
    assert bash is not None, (
        "no bash was found, so tools/flash_phone.sh cannot be exercised. "
        "This contract fails closed rather than reporting the flasher as verified."
    )
    return bash


def _one_device(serial="SERIAL123"):
    return ["%s\tfastboot" % serial]


# --------------------------------------------------------------------------
# Container integrity: the legacy contract, preserved
# --------------------------------------------------------------------------
def test_bash_flasher_rejects_fabricated_payloads(tmp_path):
    """The shell flasher must refuse the exact placeholder shape that used to ship."""
    bash = _require_bash()
    image = tmp_path / "fabricated.img"
    _boot_image(str(image), *fabricated_payloads())
    r = subprocess.run([bash, SH_SCRIPT, _to_shell_path(bash, str(image)), "info"],
                       capture_output=True, text=True, cwd=ROOT, timeout=120)
    assert r.returncode != 0, (
        "flash_phone.sh ACCEPTED a container with fabricated payloads: " + r.stdout[-400:])
    assert "REJECTED" in r.stdout, (
        "flash_phone.sh did not report a REJECTED reason for the fabricated image: " + r.stdout[-400:])


def test_bash_flasher_accepts_structurally_valid_payloads(tmp_path):
    """The check must be a discriminator, not a blanket refusal."""
    bash = _require_bash()
    image = tmp_path / "genuine.img"
    _boot_image(str(image), *genuine_payloads())
    r = subprocess.run([bash, SH_SCRIPT, _to_shell_path(bash, str(image)), "info"],
                       capture_output=True, text=True, cwd=ROOT, timeout=120)
    assert r.returncode == 0, (
        "flash_phone.sh REJECTED a structurally valid image: " + r.stdout[-400:] + r.stderr[-200:])
    assert "Payload integrity verified" in r.stdout, (
        "flash_phone.sh did not confirm payload integrity for the valid image: " + r.stdout[-400:])


def test_bash_flasher_never_claims_the_old_pipeline_is_verified(tmp_path):
    """The unconditional success line that certified fabricated payloads must be gone."""
    bash = _require_bash()
    image = tmp_path / "genuine.img"
    _boot_image(str(image), *genuine_payloads())
    r = subprocess.run([bash, SH_SCRIPT, _to_shell_path(bash, str(image)), "info"],
                       capture_output=True, text=True, cwd=ROOT, timeout=120)
    assert "Image validation and Fastboot flasher pipeline verified" not in r.stdout, (
        "flash_phone.sh still prints the unconditional '[SUCCESS] ... pipeline verified' line "
        "that used to certify fabricated payloads.")


def test_powershell_flasher_rejects_fabricated_payloads(tmp_path):
    """The PowerShell flasher must refuse the same fabricated container."""
    powershell = find_powershell()
    if powershell is None:
        _assert_ps1_source_carries_the_rejection()
        return
    image = tmp_path / "fabricated.img"
    _boot_image(str(image), *fabricated_payloads())
    r = subprocess.run([powershell, "-ExecutionPolicy", "Bypass", "-File", PS1_SCRIPT,
                        "-Mode", "Info", "-TargetImg", str(image)],
                       capture_output=True, text=True, cwd=ROOT, timeout=180)
    assert r.returncode != 0, (
        "flash_phone.ps1 ACCEPTED a container with fabricated payloads (magic plus ASCII), "
        "which is the exact artifact that used to ship.")
    assert "REJECTED" in r.stdout, (
        "flash_phone.ps1 did not report a REJECTED reason for the fabricated image: " + r.stdout[-400:])


def test_powershell_flasher_accepts_structurally_valid_payloads(tmp_path):
    """The same discriminator must hold for the Windows flasher."""
    powershell = find_powershell()
    if powershell is None:
        _assert_ps1_source_carries_the_rejection()
        return
    image = tmp_path / "genuine.img"
    _boot_image(str(image), *genuine_payloads())
    r = subprocess.run([powershell, "-ExecutionPolicy", "Bypass", "-File", PS1_SCRIPT,
                        "-Mode", "Info", "-TargetImg", str(image)],
                       capture_output=True, text=True, cwd=ROOT, timeout=180)
    assert r.returncode == 0, (
        "flash_phone.ps1 REJECTED a structurally valid image, so the check is a blanket "
        "refusal rather than a discriminator: " + r.stdout[-400:])
    assert "Payload integrity verified" in r.stdout, (
        "flash_phone.ps1 did not confirm payload integrity for the valid image: " + r.stdout[-400:])
    assert "NOT READY" in r.stdout, (
        "flash_phone.ps1 no longer states that physical-hardware readiness is not established.")


def test_powershell_flasher_never_claims_the_old_pipeline_is_verified(tmp_path):
    """The old validator printed it for images carrying no real payload at all."""
    powershell = find_powershell()
    if powershell is None:
        _assert_ps1_source_carries_the_rejection()
        return
    image = tmp_path / "genuine.img"
    _boot_image(str(image), *genuine_payloads())
    r = subprocess.run([powershell, "-ExecutionPolicy", "Bypass", "-File", PS1_SCRIPT,
                        "-Mode", "Info", "-TargetImg", str(image)],
                       capture_output=True, text=True, cwd=ROOT, timeout=180)
    assert "Image validation and Fastboot flasher pipeline verified" not in r.stdout, (
        "flash_phone.ps1 still prints the unconditional '[SUCCESS] ... pipeline verified' line "
        "that used to certify fabricated payloads.")


def _assert_ps1_source_carries_the_rejection():
    """The fallback when no PowerShell host exists on this machine.

    WHY a source-level check rather than a skipped case: the contract runner
    reports a skipped required case as a failure, so the choice is between
    failing the gate on a host without PowerShell and checking the property
    the host can check. The source still has to carry the refusal and the
    rejection report for the check to mean anything.
    """
    with open(PS1_SCRIPT, "r", encoding="utf-8") as f:
        source = f.read()
    assert "REJECTED" in source, (
        "no PowerShell host is installed to drive flash_phone.ps1, and its source no longer "
        "carries the payload rejection report.")
    assert "Payload integrity verified" in source, (
        "no PowerShell host is installed to drive flash_phone.ps1, and its source no longer "
        "carries the payload integrity confirmation.")
    assert "Image validation and Fastboot flasher pipeline verified" not in source, (
        "flash_phone.ps1 still carries the unconditional '[SUCCESS] ... pipeline verified' line "
        "that used to certify fabricated payloads.")


# --------------------------------------------------------------------------
# Image generator refusals
# --------------------------------------------------------------------------
def test_mkbootimg_refuses_a_non_aarch64_kernel(tmp_path):
    """An x86_64 kernel can never be packaged for ARM64 phone hardware."""
    kernel = tmp_path / "x86_64.elf"
    with open(kernel, "wb") as f:
        f.write(_elf(EM_X86_64))
    out = tmp_path / "phone.img"
    r = subprocess.run(["cargo", "run", "--quiet", "--manifest-path", MKBOOTIMG_MANIFEST,
                        "--", "--kernel", str(kernel),
                        "--ramdisk", str(tmp_path / "absent.cpio"),
                        "--dtb", str(tmp_path / "absent.dtb"),
                        "--output", str(out)],
                       capture_output=True, text=True, cwd=ROOT, timeout=300)
    assert r.returncode != 0, (
        "mkbootimg packaged an x86_64 kernel into an ARM64 phone image; such an image "
        "flashes cleanly and then does not boot.")
    assert "e_machine" in (r.stdout + r.stderr), (
        "mkbootimg did not report the detected ELF architecture when refusing: "
        + r.stdout[-400:] + r.stderr[-400:])
    assert not out.exists(), (
        "mkbootimg wrote a phone image even though it refused to package the kernel.")


def test_mkbootimg_refuses_a_missing_device_tree_and_ramdisk(tmp_path):
    """Missing payloads must be named, not replaced with placeholders."""
    kernel = tmp_path / "aarch64.elf"
    with open(kernel, "wb") as f:
        f.write(_elf(EM_AARCH64))
    out = tmp_path / "phone.img"
    r = subprocess.run(["cargo", "run", "--quiet", "--manifest-path", MKBOOTIMG_MANIFEST,
                        "--", "--kernel", str(kernel),
                        "--ramdisk", str(tmp_path / "absent.cpio"),
                        "--dtb", str(tmp_path / "absent.dtb"),
                        "--output", str(out)],
                       capture_output=True, text=True, cwd=ROOT, timeout=300)
    assert r.returncode != 0, "mkbootimg produced a phone image with no device tree and no ramdisk."
    combined = r.stdout + r.stderr
    assert "ramdisk" in combined and "device tree" in combined, (
        "mkbootimg did not name the missing payloads when refusing: " + combined[-400:])
    assert not out.exists(), (
        "mkbootimg wrote a phone image even though it refused to build without its payloads.")


# --------------------------------------------------------------------------
# The shell flasher's safety gates
# --------------------------------------------------------------------------
def test_flash_mode_refuses_without_the_explicit_opt_in(tmp_path):
    """MODE=flash must refuse before it builds, contacts a device, or writes."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device())
    r = flasher.run("flash")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh flash without --allow-persistent-flash exited %d, expected the refusal "
        "code %d: %s" % (r.returncode, EXIT_REFUSED, r.stdout[-400:]))
    assert "[REFUSED]" in r.stdout, (
        "flash_phone.sh did not report the refusal: " + r.stdout[-400:])
    assert flasher.calls == [], (
        "flash_phone.sh contacted the device before the persistent-flash gate refused: %r"
        % (flasher.calls,))


def test_flash_mode_refuses_when_no_device_is_connected(tmp_path):
    """Nothing to flash is not a reason to flash the wrong thing."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=[])
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="FLASH\n")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh flash with no device exited %d, expected %d: %s"
        % (r.returncode, EXIT_REFUSED, r.stdout[-400:]))
    assert "[REFUSED]" in r.stdout, (
        "flash_phone.sh did not report the refusal: " + r.stdout[-400:])
    assert flasher.calls_of("flash") == [], (
        "flash_phone.sh wrote to a device even though none was connected: %r" % (flasher.calls,))


def test_flash_mode_refuses_when_two_devices_are_connected(tmp_path):
    """An operation aimed at an ambiguous device set can land on the wrong phone."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash,
                      devices=["SERIAL123\tfastboot", "SERIAL456\tfastboot"])
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="FLASH\n")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh flash with two devices exited %d, expected %d: %s"
        % (r.returncode, EXIT_REFUSED, r.stdout[-400:]))
    assert "[REFUSED]" in r.stdout, (
        "flash_phone.sh did not report the refusal: " + r.stdout[-400:])
    assert flasher.calls_of("flash") == [], (
        "flash_phone.sh wrote to a device while two were attached: %r" % (flasher.calls,))


def test_flash_mode_refuses_when_the_product_does_not_match(tmp_path):
    """The operator names the phone; the phone has to answer with that name."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device(), product="Pixel 8")
    r = flasher.run("flash", "--allow-persistent-flash",
                    "--expected-product", "Pixel 7", confirmation="FLASH\n")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh flashed a device whose product did not match --expected-product: %s"
        % r.stdout[-400:])
    assert "[REFUSED]" in r.stdout, (
        "flash_phone.sh did not report the refusal: " + r.stdout[-400:])
    assert flasher.calls_of("flash") == [], (
        "flash_phone.sh wrote to a device whose product did not match: %r" % (flasher.calls,))


def test_flash_mode_refuses_when_the_product_differs_only_in_case(tmp_path):
    """The product gate is a whole-string, case-sensitive comparison."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device(), product="Pixel 7")
    r = flasher.run("flash", "--allow-persistent-flash",
                    "--expected-product", "pixel 7", confirmation="FLASH\n")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh accepted a product name that differs only in case: " + r.stdout[-400:])
    assert flasher.calls_of("flash") == [], (
        "flash_phone.sh wrote to a device whose product did not match exactly: %r" % (flasher.calls,))


def test_flash_mode_refuses_when_the_bootloader_is_locked(tmp_path):
    """A locked bootloader turns a write into a half-finished write."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device(), unlocked="no")
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="FLASH\n")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh flashed a device whose bootloader reports a locked state: "
        + r.stdout[-400:])
    assert "[REFUSED]" in r.stdout, (
        "flash_phone.sh did not report the refusal: " + r.stdout[-400:])
    assert flasher.calls_of("flash") == [], (
        "flash_phone.sh wrote to a device with a locked bootloader: %r" % (flasher.calls,))


def test_flash_mode_refuses_when_the_confirmation_is_not_exactly_flash(tmp_path):
    """The confirmation is typed, and it is typed exactly."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device())
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="flash\n")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh accepted a lower-case confirmation: " + r.stdout[-400:])
    assert "[ABORTED]" in r.stdout, (
        "flash_phone.sh did not report the abort: " + r.stdout[-400:])
    assert flasher.calls_of("flash") == [], (
        "flash_phone.sh wrote to the device after an inexact confirmation: %r" % (flasher.calls,))


def test_flash_mode_refuses_when_stdin_is_closed(tmp_path):
    """A closed stdin is not a confirmation."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device())
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh treated a closed stdin as a confirmation: " + r.stdout[-400:])
    assert flasher.calls_of("flash") == [], (
        "flash_phone.sh wrote to the device after a closed stdin: %r" % (flasher.calls,))


def test_flash_mode_writes_only_after_the_exact_confirmation(tmp_path):
    """The whole point of the gates: the write happens last, and only after FLASH."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device())
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="FLASH\n")
    assert r.returncode == 0, (
        "flash_phone.sh refused a correctly confirmed flash: %s %s" % (r.stdout[-400:], r.stderr[-400:]))
    flashes = flasher.calls_of("flash")
    assert len(flashes) == 1, (
        "expected exactly one fastboot flash invocation, got %r" % (flasher.calls,))
    assert flashes[0][1] == "boot", (
        "flash_phone.sh wrote to partition %r, expected 'boot'" % (flashes[0][1],))
    assert flashes[0][2] == flasher.image_arg, (
        "flash_phone.sh wrote %r, expected the validated image %r" % (flashes[0][2], flasher.image_arg))
    assert len(flasher.calls_of("reboot")) == 1, (
        "flash_phone.sh did not reboot the device after a successful flash: %r" % (flasher.calls,))


def test_flash_mode_accepts_an_exactly_matching_expected_product(tmp_path):
    """The product gate must not block the phone it was written for."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device(), product="Pixel 7")
    r = flasher.run("flash", "--allow-persistent-flash",
                    "--expected-product", "Pixel 7", confirmation="FLASH\n")
    assert r.returncode == 0, (
        "flash_phone.sh refused the phone its --expected-product named: %s" % r.stdout[-400:])
    assert len(flasher.calls_of("flash")) == 1, (
        "flash_phone.sh did not write the image after the product matched: %r" % (flasher.calls,))


def test_flash_mode_names_the_device_partition_and_digest_before_writing(tmp_path):
    """The operator has to see what is about to be written, and to which phone."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device("SERIAL123"))
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="FLASH\n")
    assert "[DANGER] Device serial: SERIAL123" in r.stdout, (
        "the [DANGER] summary does not name the device serial: " + r.stdout[-600:])
    assert "[DANGER] Target partition: boot" in r.stdout, (
        "the [DANGER] summary does not name the target partition: " + r.stdout[-600:])
    assert ("[DANGER] Image SHA-256: " + flasher.digest) in r.stdout, (
        "the [DANGER] summary does not carry the image digest: " + r.stdout[-600:])
    assert "Type FLASH to continue" in r.stdout, (
        "the script did not ask for the FLASH confirmation: " + r.stdout[-600:])


def test_flash_mode_reports_a_failed_device_write(tmp_path):
    """A fastboot failure is a failure, and it must not be reported as a flash."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device(), flash_fails=True)
    r = flasher.run("flash", "--allow-persistent-flash", confirmation="FLASH\n")
    assert r.returncode == EXIT_FAILED, (
        "flash_phone.sh reported %d for a failed fastboot flash, expected %d"
        % (r.returncode, EXIT_FAILED))
    assert flasher.calls_of("reboot") == [], (
        "flash_phone.sh rebooted the device after the write failed: %r" % (flasher.calls,))


def test_boot_mode_refuses_when_two_devices_are_connected(tmp_path):
    """A RAM boot aimed at the wrong phone is still the wrong phone."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash,
                      devices=["SERIAL123\tfastboot", "SERIAL456\tfastboot"])
    r = flasher.run("boot")
    assert r.returncode == EXIT_REFUSED, (
        "flash_phone.sh boot with two devices exited %d, expected %d: %s"
        % (r.returncode, EXIT_REFUSED, r.stdout[-400:]))
    assert flasher.calls_of("boot") == [], (
        "flash_phone.sh booted a device while two were attached: %r" % (flasher.calls,))


def test_boot_mode_without_a_device_keeps_its_waiting_state(tmp_path):
    """A tethered RAM boot writes nothing, so 'nobody is connected yet' is not a refusal."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=[])
    r = flasher.run("boot")
    assert r.returncode == 0, (
        "flash_phone.sh boot with no device exited %d, expected the historical 0: %s"
        % (r.returncode, r.stdout[-400:]))
    assert "[WAITING]" in r.stdout, (
        "flash_phone.sh did not report the waiting state: " + r.stdout[-400:])
    assert flasher.calls_of("boot") == [], (
        "flash_phone.sh booted a device that was not connected: %r" % (flasher.calls,))


def test_boot_mode_with_one_device_runs_the_ram_boot(tmp_path):
    """The non-destructive path must still do its job."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device())
    r = flasher.run("boot")
    assert r.returncode == 0, (
        "flash_phone.sh boot with one device exited %d: %s %s"
        % (r.returncode, r.stdout[-400:], r.stderr[-400:]))
    boots = flasher.calls_of("boot")
    assert len(boots) == 1 and boots[0][1] == flasher.image_arg, (
        "flash_phone.sh did not run fastboot boot on the validated image: %r" % (flasher.calls,))


def test_usage_errors_are_reported_as_usage_errors(tmp_path):
    """A wrong command line is distinguishable from a refused flash."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device())
    for args in (("--not-a-flag",),
                 ("--expected-product",),
                 ("--expected-product=",),
                 ("image", "flash", "extra"),
                 ("image", "flsh")):
        r = flasher.run(*args)
        assert r.returncode == EXIT_USAGE, (
            "flash_phone.sh %r exited %d, expected the usage code %d"
            % (list(args), r.returncode, EXIT_USAGE))
    assert flasher.calls_of("flash") == [], (
        "a usage error still reached the device: %r" % (flasher.calls,))


def test_help_documents_the_gates_and_the_exit_codes(tmp_path):
    """The operator has to be able to find out what the script refuses to do."""
    bash = _require_bash()
    flasher = Flasher(tmp_path, bash, devices=_one_device())
    r = flasher.run("--help", image=False)
    assert r.returncode == 0, "flash_phone.sh --help exited %d" % r.returncode
    for expected in ("--allow-persistent-flash",
                     "--expected-product",
                     "Exit codes:",
                     "case-sensitive",
                     "Exactly one device"):
        assert expected in r.stdout, (
            "flash_phone.sh --help does not document %r: %s" % (expected, r.stdout[-600:]))


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-v"]))
