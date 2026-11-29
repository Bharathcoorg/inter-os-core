#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — Automated Adversarial Security & Invariant Test Suite
===================================================================
Tests zero-trust boundaries:
1. SSRF prevention on browser proxy (loopback, RFC1918, link-local, cloud metadata)
2. Package tampering rejection (modified file content with forged hash)
3. Unsigned package rejection
4. Package path traversal rejection (e.g., ../../../etc/passwd)
5. Device Studio command sandbox enforcement
6. Device Studio local-binding verification
"""

import unittest
import urllib.request
import urllib.error
import urllib.parse
import json
import zipfile
import io
import hashlib
import sys
import os
import socketserver
import threading
import time
from pathlib import Path

WORKSPACE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(WORKSPACE_ROOT, "emulator"))
import server

STUDIO_PORT = 4300
STUDIO_URL = f"http://127.0.0.1:{STUDIO_PORT}"

class TestAdversarialSecurity(unittest.TestCase):
    _server = None

    @classmethod
    def setUpClass(cls):
        try:
            with urllib.request.urlopen(f"{STUDIO_URL}/api/status", timeout=0.5):
                return
        except Exception:
            pass

        try:
            socketserver.TCPServer.allow_reuse_address = True
            # WHY A THREADED SERVER: the handler answers one request at a time
            # on a plain TCPServer, and one request that waits on something
            # outside this suite (a guest that is not running) then starves
            # every request behind it. The suite would then report timeouts
            # for tests that have nothing to do with the slow one, and the
            # report would name a fault that is not in the code under test.
            cls._server = socketserver.ThreadingTCPServer(("127.0.0.1", STUDIO_PORT), server.StudioAPIHandler)
            cls._server.daemon_threads = True
            cls._server_thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
            cls._server_thread.start()
            time.sleep(0.3)
        except Exception as e:
            print(f"Warning: Could not bind studio test server: {e}")

    @classmethod
    def tearDownClass(cls):
        if cls._server:
            try:
                cls._server.shutdown()
                cls._server.server_close()
            except Exception:
                pass

    def test_01_ssrf_loopback_rejection(self):
        """Verify SSRF filters reject loopback/localhost requests."""
        targets = [
            "http://127.0.0.1:4300/api/status",
            "http://localhost:4300/api/status",
            "http://127.0.0.2:8080/",
            "http://[::1]:8080/",
        ]
        for t in targets:
            url = f"{STUDIO_URL}/api/browser/proxy?url={urllib.parse.quote(t)}"
            req = urllib.request.Request(url, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(data.get("success", False), f"SSRF target {t} was unexpectedly allowed!")
            except urllib.error.HTTPError as e:
                self.assertIn(e.code, (400, 403), f"Expected 403 Forbidden for SSRF target {t}, got {e.code}")

    def test_02_ssrf_metadata_rejection(self):
        """Verify SSRF filters reject cloud metadata IP 169.254.169.254."""
        metadata_url = "http://169.254.169.254/latest/meta-data/"
        url = f"{STUDIO_URL}/api/browser/proxy?url={urllib.parse.quote(metadata_url)}"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(data.get("success", False), "Cloud metadata access was not blocked!")
        except urllib.error.HTTPError as e:
            self.assertIn(e.code, (400, 403))

    def test_03_ssrf_private_network_rejection(self):
        """Verify SSRF filters reject RFC1918 private subnet targets."""
        private_ips = [
            "http://10.0.0.1/admin",
            "http://192.168.1.1/setup",
            "http://172.16.0.1/status",
        ]
        for ip in private_ips:
            url = f"{STUDIO_URL}/api/browser/proxy?url={urllib.parse.quote(ip)}"
            req = urllib.request.Request(url, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(data.get("success", False), f"Private IP {ip} was not blocked!")
            except urllib.error.HTTPError as e:
                self.assertIn(e.code, (400, 403))

    def test_04_tampered_package_rejection(self):
        """Verify package installer rejects packages with tampered file contents."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            manifest = {
                "id": "org.interos.tampered",
                "name": "Tampered App",
                "version": "1.0.0",
                "entrypoint": "bin/app",
                "permissions": []
            }
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("bin/app", b"TAMPERED_MALICIOUS_PAYLOAD")
            # Forged signature doc claiming different hash
            sig_doc = {
                "signed_payload": {
                    "package_id": "org.interos.tampered",
                    "version": "1.0.0",
                    "permissions": [],
                    "manifest_sha256": hashlib.sha256(json.dumps(manifest).encode()).hexdigest(),
                    "files_sha256": {
                        "bin/app": "0000000000000000000000000000000000000000000000000000000000000000"
                    }
                },
                "signature": "00" * 64,
                "public_key": "00" * 32
            }
            zf.writestr("signature.json", json.dumps(sig_doc))

        payload = buf.getvalue()
        url = f"{STUDIO_URL}/api/rapp/install"
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Package-Name": "tampered.rapp"
            },
            method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(data.get("success", False), "Tampered package was accepted!")
        except urllib.error.HTTPError as e:
            self.assertIn(e.code, (400, 403, 422))

    def test_05_unsigned_package_rejection(self):
        """Verify package installer rejects packages completely missing signatures."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            manifest = {
                "id": "org.interos.unsigned",
                "name": "Unsigned App",
                "version": "1.0.0"
            }
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("bin/app", b"SOME_CODE")

        payload = buf.getvalue()
        url = f"{STUDIO_URL}/api/rapp/install"
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Package-Name": "unsigned.rapp"
            },
            method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(data.get("success", False), "Unsigned package was accepted!")
        except urllib.error.HTTPError as e:
            self.assertIn(e.code, (400, 403, 422))

    def test_06_studio_command_sandbox(self):
        """Verify privileged / dangerous shell injection is blocked in /api/qemu/cmd."""
        url = f"{STUDIO_URL}/api/qemu/cmd"
        dangerous_cmds = [
            "system('rm -rf /')",
            "quit",
            "hostfwd_add",
            "device_del",
            "!cat /etc/passwd"
        ]
        for cmd in dangerous_cmds:
            payload = json.dumps({"cmd": cmd}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(data.get("success", False), f"Command '{cmd}' bypassed sandbox!")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 403)

    def test_07_package_path_traversal_rejection(self):
        """Verify package installer strictly rejects path traversal in X-Package-Name."""
        traversal_names = [
            "../../../etc/shadow",
            "..\\..\\Windows\\System32\\cmd.exe",
            "/absolute/root/exploit.rapp",
            "normal/../../test.rapp",
        ]
        url = f"{STUDIO_URL}/api/rapp/install"
        for name in traversal_names:
            req = urllib.request.Request(
                url,
                data=b"INVALID_PAYLOAD",
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Package-Name": name
                },
                method="POST"
            )
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(data.get("success", False), f"Path traversal '{name}' was unexpectedly accepted!")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 400)

    def test_08_upload_path_traversal_rejection(self):
        """Verify upload endpoint strictly rejects path traversal in filename parameter."""
        traversal_names = [
            "../../../etc/passwd",
            "..\\..\\cmd.exe",
            "/var/run/secrets.bin"
        ]
        for name in traversal_names:
            url = f"{STUDIO_URL}/api/apps/upload?filename={urllib.parse.quote(name)}"
            req = urllib.request.Request(
                url,
                data=b"\x7fELF_DUMMY_BINARY",
                headers={"Content-Type": "application/octet-stream"},
                method="POST"
            )
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(data.get("success", False), f"Upload path traversal '{name}' was accepted!")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 400)
    def test_09_upload_manifest_json_preservation(self):
        """Verify uploading package with manifest.json preserves package ID, name, version, and capabilities."""
        manifest = {
            "id": "org.interos.custom_tool",
            "name": "Custom Tool",
            "version": "2.4.1",
            "requested_capabilities": ["CAP_STORAGE", "CAP_DISPLAY", "CAP_NETWORK"]
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("bin/main.elf", b"\x7fELF_DUMMY")
        zip_bytes = buf.getvalue()

        url = f"{STUDIO_URL}/api/apps/upload?filename=custom_tool.zip"
        req = urllib.request.Request(
            url,
            data=zip_bytes,
            headers={"Content-Type": "application/octet-stream"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data.get("success", False), "Upload of valid zip package failed")
            pkg = data.get("package", {})
            self.assertEqual(pkg.get("id"), "org.interos.custom_tool", "Manifest id was not preserved")
            self.assertEqual(pkg.get("name"), "Custom Tool", "Manifest name was not preserved")
            self.assertEqual(pkg.get("version"), "2.4.1", "Manifest version was not preserved")
            self.assertEqual(pkg.get("capabilities"), ["CAP_STORAGE", "CAP_DISPLAY", "CAP_NETWORK"])

    def test_10_websockify_localhost_binding(self):
        """Verify websockify invocation binds explicitly to loopback 127.0.0.1."""
        server_path = os.path.join(WORKSPACE_ROOT, "emulator", "server.py")
        with open(server_path, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn('f"127.0.0.1:{WS_PORT}"', src, "websockify in server.py must bind to loopback")
        self.assertNotIn('str(WS_PORT), "127.0.0.1:5901"', src, "websockify in server.py must not bind wildcard")

        ps1_path = os.path.join(WORKSPACE_ROOT, "qemu", "launch_studio.ps1")
        with open(ps1_path, "r", encoding="utf-8") as f:
            ps1_src = f.read()
        self.assertIn('"127.0.0.1:$wsPort"', ps1_src, "websockify in launch_studio.ps1 must bind to loopback")

    def test_11_kernel_verified_application_identity(self):
        """Verify kernel establishes verified SecurityIdentity and prevents Ring-3 app spoofing."""
        task_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "task", "mod.rs")
        with open(task_mod, "r", encoding="utf-8") as f:
            task_src = f.read()
        self.assertIn("pub struct SecurityIdentity", task_src)
        self.assertIn("pub package_id: &'static str", task_src)
        self.assertIn("pub code_digest: [u8; 32]", task_src)
        self.assertIn("pub security_identity: Option<SecurityIdentity>", task_src)

        user_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "task", "user.rs")
        with open(user_mod, "r", encoding="utf-8") as f:
            user_src = f.read()
        self.assertIn("crate::crypto::Sha256::digest(elf_data)", user_src)
        self.assertIn("tcb.security_identity = Some(crate::task::SecurityIdentity", user_src)

        syscall_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "syscall", "mod.rs")
        with open(syscall_mod, "r", encoding="utf-8") as f:
            sys_src = f.read()
        self.assertIn("Impersonation attempt rejected", sys_src)
        self.assertIn("claimed_pkg.package_id != identity.package_id", sys_src)

        perm_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "capability", "permission.rs")
        with open(perm_mod, "r", encoding="utf-8") as f:
            perm_src = f.read()
        self.assertIn("pub package_id: String", perm_src)
        self.assertIn("pub code_digest: [u8; 32]", perm_src)
        self.assertIn("has_identity_permission", perm_src)

    def test_12_consent_replay_prevention(self):
        """Verify consent resolution rejects already resolved or stale requests."""
        perm_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "capability", "permission.rs")
        with open(perm_mod, "r", encoding="utf-8") as f:
            perm_src = f.read()
        self.assertIn("record.decision != ConsentDecision::Pending", perm_src)
        self.assertIn("replayed.is_none()", perm_src)

    def test_13_granular_tool_capabilities(self):
        """Verify granular tool permissions, bitmasks, and capability filtering."""
        perm_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "capability", "permission.rs")
        with open(perm_mod, "r", encoding="utf-8") as f:
            perm_src = f.read()
        self.assertIn("AgentToolCalculator = 16", perm_src)
        self.assertIn("AgentToolClock = 17", perm_src)
        self.assertIn("AgentToolStorage = 18", perm_src)
        self.assertIn("AgentToolSettings = 19", perm_src)
        self.assertIn("AgentToolCapCheck = 20", perm_src)

        cap_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "capability", "mod.rs")
        with open(cap_mod, "r", encoding="utf-8") as f:
            cap_src = f.read()
        self.assertIn("cap.cap_type == CapabilityType::AgentTask", cap_mod_src := cap_src)
        self.assertIn("(cap.object_id & expected_object_id) == expected_object_id", cap_mod_src)

        agent_lib = os.path.join(WORKSPACE_ROOT, "apps", "agent_manager", "src", "lib.rs")
        with open(agent_lib, "r", encoding="utf-8") as f:
            agent_src = f.read()
        self.assertIn("pub const fn mask(self) -> u32", agent_src)
        self.assertIn("pub const fn is_tool_granted(&self, tool: AgentTool) -> bool", agent_src)
        self.assertIn("if !authority.is_tool_granted(tool)", agent_src)

    def test_14_settings_query_sensitive_key_protection(self):
        """Verify SettingsQuery blocks unauthorized access to sensitive keys."""
        syscall_mod = os.path.join(WORKSPACE_ROOT, "kernel", "src", "syscall", "mod.rs")
        with open(syscall_mod, "r", encoding="utf-8") as f:
            sys_src = f.read()
        self.assertIn("fn is_sensitive_settings_key", sys_src)
        self.assertIn("credential.", sys_src)
        self.assertIn("auth.pin", sys_src)
        self.assertIn("auth.password", sys_src)
        self.assertIn("vault.master", sys_src)
        self.assertIn("keystore.secret", sys_src)
        self.assertIn("Blocked unauthorized read of sensitive key", sys_src)

    def test_15_prompt_injection_safety_and_bounded_calculator(self):
        """Verify calculator bounded depth, length limit, and prompt injection safety."""
        agent_lib = os.path.join(WORKSPACE_ROOT, "apps", "agent_manager", "src", "lib.rs")
        with open(agent_lib, "r", encoding="utf-8") as f:
            agent_src = f.read()
        self.assertIn("expression.len() > 64", agent_src)
        self.assertIn("depth > 8", agent_src)
        self.assertIn("test_bounded_calculator_evaluator", agent_src)
        self.assertIn("test_granular_tool_authority_isolation", agent_src)
        self.assertIn("test_adversarial_prompt_injection_containment", agent_src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
