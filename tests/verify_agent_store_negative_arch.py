#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""QEMU negatives for the signed Agent Store install boundary.

Proves two audit findings closed on real guests:

  A-2: a validly signed package built for another architecture is refused at
       install/verify -- not only at spawn -- and never enters the durable
       registry. The test sends it through both the direct legacy commit path
       (debug image, where the verb exists) and the staging path, and checks
       STUDIO_PKG_LIST for the id.

  A-1: the legacy unauthenticated COM1 `RAPP_COMMIT` and `RAPP_UNINSTALL`
       verbs are compiled out of a production image (debug-control-plane OFF)
       and refused by name, while the debug image keeps the positive staging
       path. The production test sends the same commit and uninstall and
       asserts the feature-named refusal and that nothing installed.

Run: python tests/verify_agent_store_negative_arch.py

Both images are rebuilt when they are older than the touched kernel sources, so
a stale image cannot make this test pass against the old kernel.
"""

import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    find_qemu,
    get_free_port,
    kill_proc_on_port,
)
from verify_agent_store_update_uninstall import studio_pkg_list  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEBUG_IMG = os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")
PROD_IMG = os.path.join(ROOT, "target", "inter-os-bios.img")
OUT_DIR = os.path.abspath("target/verify_agent_store_negative_arch")

SIG_OFFSET = 0x70
SIG_END = 0xB0
WRONG_ID = "com.example.wrongarch"
PUB_NAME = "wrongarch-dev"
SOURCES = [
    os.path.join(ROOT, "kernel", "src", "package", "rapp.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "registry.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "mod.rs"),
    os.path.join(ROOT, "kernel", "src", "syscall", "mod.rs"),
    os.path.join(ROOT, "kernel", "src", "serial.rs"),
    os.path.join(ROOT, "kernel", "Cargo.toml"),
]


def make_signed_rapp_arch(package_id, version, arch, priv):
    """Build a signed RAPP v2 with an explicit architecture field."""
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pkg = bytearray()
    pkg += b"RAPP"
    pkg += (2).to_bytes(2, "little")      # format version 2
    pkg += arch.to_bytes(2, "little")     # 0=x86_64, 1=aarch64, 2=riscv64, 3=wasm
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]
    pkg += pub
    pkg += version[0].to_bytes(2, "little")
    pkg += version[1].to_bytes(2, "little")
    pkg += version[2].to_bytes(2, "little")
    pkg += (1).to_bytes(2, "little")      # capability count
    import hashlib
    pkg += hashlib.sha256(b"\x7fELF_PROBE_SIGNED").digest()  # 0x50
    pkg += b"\0" * 64                     # signature placeholder 0x70..0xB0
    payload = b"\x7fELF_PROBE_SIGNED"
    pkg += len(payload).to_bytes(4, "little")  # 0xB0 payload length
    pkg += (15).to_bytes(2, "little")      # capability 15 (ordinary)
    pkg += payload
    sig = priv.sign(bytes(pkg))
    pkg[SIG_OFFSET:SIG_END] = sig
    return bytes(pkg)


def build_if_stale(kind, image):
    """Rebuild the image when a touched kernel source is newer than it."""
    if os.path.isfile(image) and os.path.getmtime(image) >= max(
        os.path.getmtime(s) for s in SOURCES if os.path.isfile(s)
    ):
        print(f"[NEG] reusing fresh image {os.path.relpath(image, ROOT)}")
        return
    env = dict(os.environ)
    if kind == "debug":
        env["INTEROS_DEBUG_CONTROL_PLANE"] = "1"
        target = "acceptance_dev"
    else:
        env.pop("INTEROS_DEBUG_CONTROL_PLANE", None)
        target = "demo"
    print(f"[NEG] building {target} (this can take a few minutes)...", flush=True)
    res = subprocess.run(
        [sys.executable, "tools/interos.py", "build", target],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if res.returncode != 0:
        print(res.stdout[-6000:])
        raise SystemExit(f"[NEG] build failed for {target}")
    if not os.path.isfile(image):
        raise SystemExit(f"[NEG] build reported success but {image} is missing")


def boot(image, data_disk):
    ser_port = get_free_port()
    mon_port = get_free_port()
    time.sleep(0.2)
    qemu = find_qemu("qemu-system-x86_64.exe")
    args = [
        qemu, "-machine", "q35", "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={image},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M", "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline", "-no-reboot",
    ]
    kill_proc_on_port(ser_port)
    kill_proc_on_port(mon_port)
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(0.5)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        for _ in range(60):
            try:
                sock.connect(("127.0.0.1", ser_port))
                break
            except OSError:
                if proc.poll() is not None:
                    raise AssertionError("QEMU exited during boot")
                time.sleep(0.5)
        sock.settimeout(0.5)
        reader = SerialReader(sock)
        if not reader.wait_for(
            ["[BOOT] Serial COM1 online", "[LAUNCHER USERSPACE] Live launcher online"],
            timeout=90.0,
            print_keywords=["BOOT", "LAUNCHER"],
        ):
            reader.drain_for(3.0)
            raise AssertionError("guest did not reach the serial/launcher prompt")
        reader.drain_for(2.0)
    except Exception:
        # Do not leak a QEMU process or a half-open socket when the guest
        # never reaches the prompt or dies during boot.
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        sock.close()
        raise
    return proc, sock, reader


def legacy_send(reader, pkg, pid):
    """The pre-staging COM1 path: RAPP_BEGIN / RAPP_CHUNK / RAPP_COMMIT."""
    reader.send(f"RAPP_BEGIN {pid} {len(pkg)}\n".encode())
    assert reader.wait_for(f"READY package={pid}", timeout=20.0), "RAPP_BEGIN not ready"
    for offset in range(0, len(pkg), 24):
        reader.send(f"RAPP_CHUNK {offset} {pkg[offset:offset + 24].hex()}\n".encode())
        assert reader.wait_for(f"CHUNK offset={offset}", timeout=20.0), f"chunk {offset} not acked"
    reader.send(b"RAPP_COMMIT\n")


def stage_send(reader, pkg, pid):
    """The inert supply path: RAPP_STAGE / RAPP_STAGE_CHUNK / STAGE_COMMIT."""
    reader.send(f"RAPP_STAGE {pid} {len(pkg)}\n".encode())
    assert reader.wait_for(f"READY package={pid}", timeout=20.0), "RAPP_STAGE not ready"
    for offset in range(0, len(pkg), 24):
        reader.send(f"RAPP_STAGE_CHUNK {offset} {pkg[offset:offset + 24].hex()}\n".encode())
        assert reader.wait_for(f"CHUNK offset={offset}", timeout=20.0), f"stage chunk {offset} not acked"
    reader.send(b"RAPP_STAGE_COMMIT\n")


def check(cond, msg, failures):
    if cond:
        print(f"[NEG] PASS: {msg}", flush=True)
    else:
        print(f"[NEG] FAIL: {msg}", flush=True)
        failures.append(msg)


def run_debug_phase(failures):
    data_disk = os.path.join(OUT_DIR, "debug_data.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)
    priv = ed25519.Ed25519PrivateKey.generate()
    wrong = make_signed_rapp_arch(WRONG_ID, (1, 0, 0), 1, priv)  # aarch64
    proc, sock, reader = boot(DEBUG_IMG, data_disk)
    try:
        reader.send(f"RAPP_TRUST {priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()} {PUB_NAME}\n".encode())
        assert reader.wait_for(f"TRUSTED publisher={PUB_NAME}", timeout=20.0), "trust failed"

        # Direct commit: the debug verb exists, but the arch gate must refuse
        # before the blob put / registry stage.
        legacy_send(reader, wrong, WRONG_ID)
        ok = reader.wait_for("REJECT architecture does not match this kernel", timeout=30.0)
        check(ok, "direct commit of an aarch64 package is refused by arch (debug image)", failures)
        check(
            not any("[RAPP_HOST] INSTALLED id=" + WRONG_ID in l for l in reader.captured_logs),
            "direct commit did not install the wrong-arch package",
            failures,
        )
        rows = studio_pkg_list(reader) or []
        check(WRONG_ID not in [r[0] for r in rows], "wrong-arch package absent from STUDIO_PKG_LIST", failures)

        # Staging: inert supply must refuse before writing /packages.
        stage_send(reader, wrong, WRONG_ID)
        ok = reader.wait_for("REJECT architecture does not match this kernel", timeout=30.0)
        check(ok, "staging of an aarch64 package is refused by arch", failures)
        check(
            not any(f"STAGED id={WRONG_ID} " in l for l in reader.captured_logs),
            "staging did not write a wrong-arch package into /packages",
            failures,
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        sock.close()
        with open(os.path.join(OUT_DIR, "serial_debug.txt"), "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(reader.captured_logs) + "\n")


def run_production_phase(failures):
    data_disk = os.path.join(OUT_DIR, "prod_data.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)
    priv = ed25519.Ed25519PrivateKey.generate()
    wrong = make_signed_rapp_arch(WRONG_ID, (1, 0, 0), 1, priv)
    proc, sock, reader = boot(PROD_IMG, data_disk)
    try:
        # The same verbs the debug image accepts: in a production image the
        # direct commit must be refused by name before it touches the store.
        legacy_send(reader, wrong, WRONG_ID)
        ok = reader.wait_for(
            "REJECT legacy commit: production install control requires the debug-control-plane feature",
            timeout=30.0,
        )
        check(ok, "production image refuses RAPP_COMMIT by name", failures)
        check(
            not any("[RAPP_HOST] INSTALLED id=" + WRONG_ID in l for l in reader.captured_logs),
            "production image did not install through RAPP_COMMIT",
            failures,
        )

        reader.send(f"RAPP_UNINSTALL {WRONG_ID}\n".encode())
        ok = reader.wait_for(
            "REJECT uninstall: production uninstall control requires the debug-control-plane feature",
            timeout=30.0,
        )
        check(ok, "production image refuses RAPP_UNINSTALL by name", failures)

        # The guest is still alive and serving: the refusal did not wedge it.
        reader.send(b"STUDIO_PKG_LIST\n")
        check(reader.wait_for("[STUDIO_PKG] END", timeout=20.0),
              "production guest still answers STUDIO_PKG_LIST after the refusals", failures)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        sock.close()
        with open(os.path.join(OUT_DIR, "serial_production.txt"), "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(reader.captured_logs) + "\n")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    failures = []
    build_if_stale("debug", DEBUG_IMG)
    build_if_stale("production", PROD_IMG)
    run_debug_phase(failures)
    run_production_phase(failures)
    print()
    if failures:
        print(f"[NEG] FAILED: {'; '.join(failures)}")
        return 1
    print("[NEG] PASSED: wrong-arch packages are refused at install/verify on the debug image; "
          "production refuses the legacy COM1 commit and uninstall by name.")
    return 0


if __name__ == "__main__":
    sys.exit(main())