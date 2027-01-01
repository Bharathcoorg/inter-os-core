#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Syscall and capability parity between the public SDKs and the kernel.

The TypeScript and Go SDKs are `.rapp` packaging SDKs: neither issues a
single syscall. The parity they owe the kernel is therefore carried by the
tables and names they publish, and by the syscall numbers they name in their
prose. This contract pins each of those against the kernel's own source:

  1. the Rust reference SDK's `SyscallNumber` enum is in exact bijection
     with the kernel's `sys_dispatch` arms (numbers AND handler names), so
     the reference the other two SDKs align against cannot drift;
  2. every syscall number the TS/Go SDKs NAME in their prose (e.g.
     "NotificationPost (syscall 110)") is a number the kernel dispatches,
     and dispatches to the handler named;
  3. the TypeScript SDK's runtime export surface is pinned: a syscall entry
     point or FFI bridge cannot appear without changing the set;
  4. the TypeScript capability and consent tables carry the kernel's raw
     ids and variant names for every declarable manifest id, and name no
     id the kernel refuses in a manifest;
  5. the same for the Go SDK's constants (this is what caught
     `CapFrameBuffer` for the kernel's `FrameBufferDirect`);
  6. the Go ladder check states the kernel's contiguous bound and carries
     the kernel's extension ids as VALUES;

WHY the kernel is parsed and not transcribed: a transcribed number passes
against a kernel that moved. Dispatch arms are read out of `sys_dispatch`
with brace-depth tracking (the kernel's arm indentation is not uniform),
handler names from the `// Name:` comment inside each arm's own region,
capability ids from `CapabilityType::to_raw`, the reference SDK's function
bodies, the dispatch table, and the handler bodies -- every hop parsed,
none assumed.

MUTATION PROOF: `INTEROS_TEST_SDK_RUST_LIB`, `INTEROS_TEST_SDK_TS_DIR` and
`INTEROS_TEST_SDK_GO_DIR` redirect the source under test to copies. Every
case below has been run against a deliberately broken copy and fails on the
mutation, while passing against the repository. The kernel paths are never
redirected: the ground truth is the kernel.
"""

import importlib.util
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Sources under test. Defaults are the repository's; the overrides exist for
# the mutation proof (see the module docstring). The kernel is never redirected.
RUST_LIB = Path(os.environ.get(
    "INTEROS_TEST_SDK_RUST_LIB",
    str(ROOT / "sdk" / "rust" / "interos-std" / "src" / "lib.rs"),
))
TS_DIR = Path(os.environ.get("INTEROS_TEST_SDK_TS_DIR", str(ROOT / "sdk" / "typescript")))
GO_DIR = Path(os.environ.get("INTEROS_TEST_SDK_GO_DIR", str(ROOT / "sdk" / "go")))
KERNEL_SYSCALL = ROOT / "kernel" / "src" / "syscall" / "mod.rs"
KERNEL_CAP = ROOT / "kernel" / "src" / "capability" / "mod.rs"
KERNEL_CONSENT = ROOT / "kernel" / "src" / "capability" / "permission.rs"
KERNEL_MINTER = ROOT / "kernel" / "src" / "task" / "user.rs"
KERNEL_RAPP = ROOT / "kernel" / "src" / "package" / "rapp.rs"
HOST_TOOL = ROOT / "tools" / "interos.py"

TS_SRC_FILES = ("builder.ts", "crypto.ts", "index.ts", "types.ts", "test.ts")
GO_SRC_FILES = ("rapp/builder.go", "rapp/types.go", "rapp/crypto.go")


# ---------------------------------------------------------------------------
# Kernel-side parsers (the ground truth; never redirected)
# ---------------------------------------------------------------------------
def kernel_dispatch_arms():
    """syscall number -> handler name (or None), from sys_dispatch.

    Brace-depth tracking so a non-uniform arm indentation cannot hide an
    arm; the handler name is read from a `// Name:` comment INSIDE the arm's
    own region -- from the arm's number up to the next arm's number -- so an
    unnamed arm (sys_yield, sys_exit) answers None instead of borrowing the
    following arm's comment. Also returns each arm's region for case 7.
    """
    text = KERNEL_SYSCALL.read_text(encoding="utf-8")
    start = text.index('pub extern "C" fn sys_dispatch')
    mstart = text.index("let ret: i64 = match num {", start)
    open_idx = text.index("{", mstart)
    depth = 1
    i = open_idx + 1
    found = []
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            i += 1
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                break
        elif depth == 1 and ch.isdigit():
            m = re.match(r"(\d+)\s*=>", text[i:])
            if m and not (text[i - 1].isalnum() or text[i - 1] == "_"):
                num = int(m.group(1))
                assert num not in dict((x, 1) for x, _ in found), f"the kernel dispatches {num} twice"
                found.append((num, i))
                i += m.end()
                continue
        i += 1
    assert found, "the kernel dispatch table could not be read"
    arms = {}
    regions = {}
    for idx, (num, pos) in enumerate(found):
        end = found[idx + 1][1] if idx + 1 < len(found) else i
        arms[num] = None
        cm = re.search(r"//\s*([A-Za-z0-9_]+)\s*:", text[pos:end])
        if cm:
            arms[num] = cm.group(1)
        regions[num] = text[pos:end]
    return arms, regions


def kernel_handler_body(name):
    """The body of `fn <name>(` in the kernel syscall module."""
    text = KERNEL_SYSCALL.read_text(encoding="utf-8")
    marker = f"pub fn {name}("
    if marker not in text:
        marker = f"fn {name}("
    start = text.index(marker)
    open_idx = text.index("{", start)
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[start:j + 1]
    raise AssertionError(f"unterminated function {name}")


def kernel_raw_capability_table():
    """CapabilityType variant -> raw id, from to_raw()."""
    text = KERNEL_CAP.read_text(encoding="utf-8")
    start = text.index("pub const fn to_raw(self) -> u64")
    end = text.index("pub const fn from_raw", start)
    return {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"CapabilityType::(\w+)\s*=>\s*(\d+)\s*,", text[start:end])
    }


def kernel_consent_table():
    """SensitivePermission variant -> consent id."""
    text = KERNEL_CONSENT.read_text(encoding="utf-8")
    start = text.index("pub enum SensitivePermission")
    end = text.index("impl SensitivePermission", start)
    return {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"^\s*(\w+)\s*=\s*(\d+)\s*,", text[start:end], re.M)
    }


def kernel_minter_table():
    """manifest id -> CapabilityType variant, from the minter's tuple arms."""
    text = KERNEL_MINTER.read_text(encoding="utf-8")
    start = text.index("fn capabilities_from_rapp_with_trust")
    end = text.index('_ => return Err("Unknown RAPP v2 capability")', start)
    table = {}
    for m in re.finditer(
        r"^\s*(\d+)\s*=>\s*\(\s*CapabilityType::(\w+)\s*,", text[start:end], re.M
    ):
        table[int(m.group(1))] = m.group(2)
    # The colliding ids 4/7/8 are shaped through the consent space in a block
    # arm rather than a tuple arm; they must still be handled explicitly.
    assert re.search(r"\b4\s*\|\s*7\s*\|\s*8\s*=>\s*\{", text[start:end]), (
        "the minter no longer handles manifest ids 4/7/8 explicitly"
    )
    return table


def kernel_ladder():
    """The declarable manifest ladder, as (contiguous_max, extension_ids)."""
    text = KERNEL_RAPP.read_text(encoding="utf-8")
    mx = re.search(r"pub const RAPP_CONTIGUOUS_CAPABILITY_ID_MAX:\s*u16\s*=\s*(\d+)\s*;", text)
    ext = re.search(
        r"pub const RAPP_EXTENSION_CAPABILITY_IDS:\s*\[\s*u16\s*;\s*\d+\s*\]\s*=\s*\[([^\]]*)\]",
        text,
    )
    assert mx and ext, "the kernel no longer states the manifest ladder"
    return int(mx.group(1)), tuple(int(t) for t in re.findall(r"\d+", ext.group(1)))


def host_capability_ids():
    """CAP_* permission name -> manifest id, from the host ladder."""
    spec = importlib.util.spec_from_file_location("interos_tool", HOST_TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return dict(module.RAPP_CAPABILITY_IDS)


# ---------------------------------------------------------------------------
# SDK-side parsers
# ---------------------------------------------------------------------------
def rust_sdk_syscall_enum():
    """The reference SDK's SyscallNumber: number -> variant name."""
    text = RUST_LIB.read_text(encoding="utf-8")
    start = text.index("pub enum SyscallNumber")
    block = text[start:text.index("// ---", start)]
    enum = {}
    for m in re.finditer(r"^\s*(\w+)\s*=\s*(\d+)\s*,", block, re.M):
        num = int(m.group(2))
        assert num not in enum, f"the Rust SDK names {num} twice"
        enum[num] = m.group(1)
    assert enum, "the Rust SDK syscall enum could not be read"
    return enum


def rust_sdk_function_syscall(fname):
    """The syscall number the reference SDK's `pub fn <fname>` issues."""
    text = RUST_LIB.read_text(encoding="utf-8")
    start = text.index(f"pub fn {fname}(")
    open_idx = text.index("{", start)
    depth = 0
    body = None
    for j in range(open_idx, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                body = text[start:j + 1]
                break
    assert body is not None, f"unterminated function {fname}"
    names = set(re.findall(r"SyscallNumber::(\w+)", body))
    assert len(names) == 1, f"std::{fname} maps to {sorted(names)}, not exactly one syscall"
    return names.pop()


def ts_manifest_constants():
    """ManifestCapability / SensitivePermission name -> value, from builder.ts."""
    text = (TS_DIR / "src" / "builder.ts").read_text(encoding="utf-8")

    def block(marker):
        idx = text.index(marker)
        start = text.index("{", idx)
        depth = 0
        for j in range(start, len(text)):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    return text[start + 1:j]
        raise AssertionError(f"unterminated block after {marker!r}")

    manifest = {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"^\s*(\w+):\s*(\d+),", block("export const ManifestCapability"), re.M)
    }
    consent = {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"^\s*(\w+):\s*(\d+),", block("export const SensitivePermission"), re.M)
    }
    return manifest, consent


def go_constants(kind):
    text = (GO_DIR / "rapp" / "types.go").read_text(encoding="utf-8")
    consts = {}
    for m in re.finditer(
        r"^\s*(Cap\w+|Perm\w+)\s+(CapabilityType|SensitivePermission)\s*=\s*(\d+)\s*$",
        text,
        re.M,
    ):
        if m.group(2) == kind:
            consts[m.group(1)] = int(m.group(3))
    return consts


def go_function_body(text, signature):
    start = text.index(signature)
    open_idx = text.index("{", start)
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[start:j + 1]
    raise AssertionError(f"unterminated function {signature!r}")


# ---------------------------------------------------------------------------
# Node execution helper
# ---------------------------------------------------------------------------
def node_can_run_ts():
    """True when Node can execute the SDK's .ts sources directly (>= 23.6)."""
    node = shutil.which("node")
    if node is None:
        return False
    try:
        res = subprocess.run(
            [node, "--input-type=module", "-e",
             f"const m = await import({json.dumps((TS_DIR / 'src' / 'builder.ts').as_uri())});"
             "process.stdout.write(typeof m.RappBuilder === 'function' ? 'OK' : 'BAD');"],
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return res.returncode == 0 and res.stdout.strip() == "OK"


# ---------------------------------------------------------------------------
# The contract
# ---------------------------------------------------------------------------
class TestSdkSyscallParityContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.arms, cls.regions = kernel_dispatch_arms()
        cls.raw = kernel_raw_capability_table()
        cls.consent = kernel_consent_table()
        cls.minter = kernel_minter_table()
        cls.contiguous_max, cls.extensions = kernel_ladder()
        cls.declarable = frozenset(range(1, cls.contiguous_max + 1)) | frozenset(cls.extensions)

    # -- 1. the reference stays faithful to the kernel ----------------------
    def test_rust_reference_enum_is_in_bijection_with_kernel_dispatch(self):
        enum = rust_sdk_syscall_enum()
        self.assertEqual(
            set(enum), set(self.arms),
            "the Rust reference and the kernel dispatch table diverge; the "
            "TypeScript and Go SDKs are aligned against this reference, so "
            "the divergence must be resolved deliberately",
        )
        for num, name in enum.items():
            kernel_name = self.arms.get(num)
            if kernel_name is not None:
                self.assertEqual(name, kernel_name, f"syscall {num}: Rust SDK says {name}, kernel says {kernel_name}")

    # -- 2. the numbers the SDKs name are numbers the kernel dispatches ------
    def test_named_syscall_numbers_in_the_sdks_exist_in_kernel_dispatch(self):
        named = 0
        for rel in TS_SRC_FILES:
            path = TS_DIR / "src" / rel
            if not path.is_file():
                continue
            for m in re.finditer(r"([A-Za-z0-9_]+)\s*\(syscall\s*(\d+)\)", path.read_text(encoding="utf-8")):
                handler, num = m.group(1), int(m.group(2))
                named += 1
                self.assertIn(num, self.arms, f"{rel} names syscall {num}, the kernel does not dispatch it")
                self.assertEqual(self.arms[num], handler, (
                    f"{rel} says {handler} is syscall {num}, "
                    f"the kernel dispatches {num} to {self.arms[num]}"
                ))
        for rel in GO_SRC_FILES:
            path = GO_DIR / rel
            if not path.is_file():
                continue
            for m in re.finditer(r"([A-Za-z0-9_]+)\s*\(syscall\s*(\d+)\)", path.read_text(encoding="utf-8")):
                handler, num = m.group(1), int(m.group(2))
                named += 1
                self.assertIn(num, self.arms, f"{rel} names syscall {num}, the kernel does not dispatch it")
                self.assertEqual(self.arms[num], handler, (
                    f"{rel} says {handler} is syscall {num}, "
                    f"the kernel dispatches {num} to {self.arms[num]}"
                ))
        # The parity claim is vacuous if no SDK prose names any syscall; the
        # NotificationPost references are the ones both SDKs carry today.
        self.assertGreaterEqual(named, 2, "no SDK prose names a syscall number; the check went vacuous")

    # -- 3. the TypeScript surface carries no syscall entry ------------------
    def test_typescript_public_surface_carries_no_syscall_entry(self):
        if not node_can_run_ts():
            self.skipTest("Node cannot execute .ts directly here")
        # The complete public surface. A syscall wrapper, an FFI bridge or
        # any other non-packaging entry point changes this set, and adding
        # one is a deliberate contract change, never a surprise.
        expected = sorted([
            "AuditVerdict", "ArchWasm", "ArchWeb", "CapabilityRisk", "CapabilityType",
            "MANIFEST_CAPABILITY_EXTENSION_IDS", "MANIFEST_CAPABILITY_MAX", "MANIFEST_CAPABILITY_MIN",
            "ManifestCapability", "RappArch", "RappBuilder", "SensitivePermission",
            "isManifestCapability", "mapWebPermissionToCapabilities", "mapWebPermissionToConsent",
            "resolveWebPermission", "sha256", "signRappV2",
        ])
        node = shutil.which("node")
        res = subprocess.run(
            [node, "--input-type=module", "-e",
             f"const m = await import({json.dumps((TS_DIR / 'src' / 'index.ts').as_uri())});"
             "process.stdout.write(JSON.stringify(Object.keys(m).sort()));"],
            capture_output=True, text=True, timeout=180,
        )
        self.assertEqual(res.returncode, 0, f"export enumeration failed: {res.stderr[:400]}")
        self.assertEqual(sorted(json.loads(res.stdout)), expected, (
            "the TypeScript SDK's public export set changed; if a packaging "
            "API was added deliberately, update this pin; a syscall entry "
            "point must never appear -- this SDK has no syscall surface"
        ))

    # -- 4/5. the capability tables carry the kernel's ids and names ---------
    def _check_capability_table(self, by_value, label, prefix):
        for cid in sorted(self.declarable):
            self.assertIn(cid, by_value, f"{label} cannot express manifest id {cid}")
            if cid in (19, 20, 21, 22, 23):
                # Domain-scoped SystemControl: the name must say which domain.
                self.assertTrue(by_value[cid].startswith(prefix + "SystemControl"), by_value[cid])
            elif cid in self.minter:
                self.assertEqual(by_value[cid], prefix + self.minter[cid], f"{label} name for id {cid} differs from the kernel")
        # 4/7/8 are shaped through the consent space by the minter; the raw
        # table still names them, and the SDK must name the raw type.
        for cid, variant in ((4, "HardwarePortIo"), (7, "ProcessSpawn"), (8, "ProcessKill")):
            self.assertEqual(self.raw[variant], cid)
            self.assertEqual(by_value[cid], prefix + variant)
        # No id the kernel refuses in a manifest may be named.
        for cid in (33, 34, 35, 36, 37, 38, 39, 43, 44, 45, 999):
            self.assertNotIn(cid, by_value, f"{label} names the non-declarable manifest id {cid}")

    def test_typescript_capability_tables_match_the_kernel(self):
        manifest, consent = ts_manifest_constants()
        self._check_capability_table({v: k for k, v in manifest.items()}, "TypeScript", "")
        for variant, cid in self.consent.items():
            self.assertIn(variant, consent, f"TypeScript is missing consent permission {variant}")
            self.assertEqual(consent[variant], cid)
        self.assertEqual(len(consent), len(self.consent))

    def test_go_capability_tables_match_the_kernel(self):
        caps = go_constants("CapabilityType")
        self._check_capability_table({v: k for k, v in caps.items()}, "Go", "Cap")
        perms = go_constants("SensitivePermission")
        for variant, cid in self.consent.items():
            self.assertIn("Perm" + variant, perms, f"Go is missing consent permission {variant}")
            self.assertEqual(perms["Perm" + variant], cid)
        self.assertEqual(len(perms), len(self.consent))

    # -- 6. the Go ladder check states the kernel's ladder as values --------
    def test_go_ladder_bounds_are_the_kernel_ladder_values(self):
        text = (GO_DIR / "rapp" / "types.go").read_text(encoding="utf-8")
        body = go_function_body(text, "func IsManifestCapability(")
        self.assertIn("ManifestCapabilityMin", body)
        self.assertRegex(body, rf"<=\s*{self.contiguous_max}\b", "the contiguous bound must be the kernel's")
        self.assertIn("ManifestCapabilityExtensionIds", body)
        mins = re.search(r"ManifestCapabilityMin CapabilityType = (\d+)", text)
        self.assertIsNotNone(mins)
        self.assertEqual(int(mins.group(1)), 1, "the ladder starts at id 1 in the kernel")
        ext = re.search(r"ManifestCapabilityExtensionIds = \[\]CapabilityType\{([^}]*)\}", text, re.S)
        self.assertIsNotNone(ext)
        named = re.findall(r"Cap(\w+)", ext.group(1))
        caps = go_constants("CapabilityType")
        self.assertEqual(
            {caps["Cap" + n] for n in named},
            set(self.extensions),
            "the Go extension ids differ from the kernel's",
        )

    # -- 7. the arch ports cover every net syscall number (G-1 step 3;
    #       increments 1d/1e grew both arches' wired sets) ---------------------
    def test_arch_dispatchers_cover_every_net_syscall_number(self):
        """G-1 step 3 of the networking arch-parity increment (extended by
        increments 1d and 1e): on both arch ports, each of the 11 SDK net
        syscall numbers is either a wired handler or a member of the explicit
        documented -38 refusal set — never an unnamed gap falling to the
        catch-all. The x86 bijection above is untouched; this is the
        arch-side minimum that keeps the shared SDK honest on every kernel
        it can run against. PLATFORM TRUTH: since increment 1d AArch64 wires
        the UDP datapath over its DTB-probed virtio-net station, and since
        increment 1e RISC-V wires the same datapath over its scanned
        virtio-net station (22/93/95 join 21/23/96 on both); both refuse
        only the genuinely-unported TCP/DNS numbers (94/97-100). Neither
        arch has TCP or DNS."""
        net_numbers = {
            21: "SYS_NET_SOCKET",
            22: "SYS_NET_SENDTO",
            23: "SYS_NET_RECVFROM",
            93: "SYS_NETWORK_POLL",
            94: "SYS_TCP_CONNECT",
            95: "SYS_NET_SEND_SOCKET",
            96: "SYS_NET_CLOSE_SOCKET",
            97: "SYS_TCP_SEND",
            98: "SYS_TCP_RECV",
            99: "SYS_DNS_RESOLVE",
            100: "SYS_TCP_CLOSE",
        }
        # Per-arch split: (wired set, named -38 refusal set, the refusal
        # or-pattern the port must carry). AArch64's refusal set shrank to
        # the genuinely-unported numbers when 1d bound the datapath; RISC-V's
        # shrank the same way when 1e bound it.
        per_arch = {
            "kernel-aarch64/src/syscall.rs": (
                {21, 22, 23, 93, 95, 96},
                {94, 97, 98, 99, 100},
                r"SYS_TCP_CONNECT\s*\|\s*SYS_TCP_SEND\s*\|\s*SYS_TCP_RECV\s*\|\s*"
                r"SYS_DNS_RESOLVE\s*\|\s*SYS_TCP_CLOSE\s*=>\s*-38,",
            ),
            "kernel-riscv64/src/syscall.rs": (
                {21, 22, 23, 93, 95, 96},
                {94, 97, 98, 99, 100},
                r"SYS_TCP_CONNECT\s*\|\s*SYS_TCP_SEND\s*\|\s*SYS_TCP_RECV\s*\|\s*"
                r"SYS_DNS_RESOLVE\s*\|\s*SYS_TCP_CLOSE\s*=>\s*-38,",
            ),
        }
        for rel, (wired, refused, refusal_re) in per_arch.items():
            self.assertEqual(
                wired | refused,
                set(net_numbers),
                f"{rel}: the wired/refused split must cover every net number exactly once",
            )
            text = (ROOT / rel).read_text(encoding="utf-8")
            for num, name in net_numbers.items():
                self.assertRegex(
                    text,
                    rf"pub const {name}: (u64|usize) = {num};",
                    f"{rel}: {name} = {num} is not a named constant",
                )
            refusal_arm = re.search(refusal_re, text)
            self.assertIsNotNone(
                refusal_arm, f"{rel}: the named -38 refusal arm is missing or reshaped"
            )
            for num in wired:
                name = net_numbers[num]
                self.assertIn(
                    f"{name} => {{",
                    text,
                    f"{rel}: {name} = {num} must be a wired handler arm",
                )
            for num in refused:
                name = net_numbers[num]
                self.assertIn(
                    name,
                    refusal_arm.group(0),
                    f"{rel}: {name} = {num} must sit in the named refusal set",
                )

    # -- 8. the x86_64 entry with its true split (G-1 increment 1f) -----------
    def test_x86_wires_every_net_number_with_its_true_split(self):
        """x86_64 wires ALL 11 SDK net syscall numbers — it keeps the full
        family and does NOT adopt the arch ports' 5-number refusal set. Since
        increment 1f the split is: the UDP subset (21/22/23/93/95/96)
        dispatches over the architecture-neutral kernel-core net module
        through kernel/src/net_bind.rs (the E1000-backed station, the core
        SocketTable + UdpDatapath), while TCP/DNS (94/97-100) stay native
        (kernel/src/net: TCP demux, the DNS resolver, retransmission
        polling). Every number is a live dispatch arm; none is refused. The
        arch-side test above keeps its named-constant/-38 shape (the arches
        name every number as a constant); x86 dispatches by number with the
        handler names the bijection test above already pins."""
        text = (ROOT / "kernel" / "src" / "syscall" / "mod.rs").read_text(encoding="utf-8")
        net_numbers = {
            21: "sys_net_socket",
            22: "sys_net_sendto",
            23: "sys_net_recvfrom",
            93: "sys_network_poll",
            94: "sys_tcp_connect",
            95: "sys_net_send_socket",
            96: "sys_net_close_socket",
            97: "sys_tcp_send",
            98: "sys_tcp_recv",
            99: "sys_dns_resolve",
            100: "sys_tcp_close",
        }
        for num, handler in net_numbers.items():
            self.assertRegex(
                text,
                rf"(?m)^\s*{num}\s*=>",
                f"x86 must keep the live dispatch arm for net number {num}",
            )
            self.assertIn(
                f"pub fn {handler}(",
                text,
                f"x86 must keep the {handler} handler for net number {num}",
            )
        # The UDP subset routes through the kernel-core binding ...
        for needle in (
            "crate::net_bind::create_socket(",
            "crate::net_bind::send_datagram(",
            "crate::net_bind::NET_SOCKET_TABLE",
            "crate::net_bind::poll_datapath()",
        ):
            self.assertIn(
                needle, text,
                f"the x86 UDP subset must dispatch over the kernel-core binding: {needle}",
            )
        # ... while the TCP/DNS handlers stay native (they never name the
        # binding — the split is visible in the code, not just in prose).
        for handler in ("sys_tcp_connect", "sys_dns_resolve"):
            body = text[text.index(f"pub fn {handler}("):]
            body = body[: body.index("\n}\n")]
            self.assertNotIn(
                "net_bind", body,
                f"{handler} is native on x86: it must not route through the binding",
            )


if __name__ == "__main__":
    unittest.main()
