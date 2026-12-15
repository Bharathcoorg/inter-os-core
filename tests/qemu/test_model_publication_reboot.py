# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Prove a model publication survives a reboot, and a revocation survives it too.

The kernel owns the durable publication transaction, so the state the device
reports after a reboot has to be the publication the kernel recorded, not
something the storage service remembered from the previous boot.

The guest is asked through the platform's own console channel: the listing
reports the model's publication-backed state, and the removal revokes the named
publication. The data disk is opened without a snapshot, so each boot reads
what the previous boot wrote.

    python tests/qemu/test_model_publication_reboot.py

The test needs the debug-control-plane image (the console channel is compiled
out of production images) and builds it when it is missing.
"""

import os
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ota_qemu  # noqa: E402

IMAGE = os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")
DATA = os.path.join(ROOT, "target", "verify", "model-lifecycle", "reboot-data.img")
LOG = os.path.join(ROOT, "target", "verify", "model-lifecycle", "publication-reboot.log")
MODEL = "kokoro-82m"
MODEL_FILE = os.path.join(ROOT, "models", "kokoro-82m.gguf")
BOOT_TIMEOUT = 900
ANSWER_TIMEOUT = 300


def log(message):
    print(message, flush=True)


def ensure_image():
    """Builds the debug-control-plane image when it is missing."""
    if os.path.exists(IMAGE):
        return
    env = dict(os.environ)
    env["INTEROS_DEBUG_CONTROL_PLANE"] = "1"
    log("building the debug-control-plane image")
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "interos.py"), "build", "demo"],
        cwd=ROOT, env=env, check=True, timeout=1800,
    )


def ensure_data_disk():
    """Provisions a fresh data disk that holds the model the test asks about.

    WHY it is provisioned every run: the test removes and reinstalls the
    publication, so a disk left over from an earlier run would start in a
    state the first boot's expectation does not describe.
    """
    if not os.path.exists(MODEL_FILE):
        raise SystemExit(
            f"{MODEL_FILE} is missing; the test cannot provision the model it installs"
        )
    log("provisioning the data disk")
    subprocess.run(
        [
            sys.executable, os.path.join(ROOT, "tools", "model_provisioning.py"), "provision",
            "--model", MODEL_FILE,
            "--vfs-path", f"/storage/models/{MODEL}.gguf",
            "--output", DATA,
            "--headroom-mib", "256",
            "--overwrite",
        ],
        cwd=ROOT, check=True, timeout=1800,
    )


class Boot:
    """One boot of the guest with the data disk attached for writing.

    WHY the boot keeps its own console log: the waits below look for the
    launcher's marker, and a log shared with the previous boot would already
    hold that marker. The command would then be sent while the guest was still
    booting, and the console would never see it.
    """

    def __init__(self, transcript):
        self.lines = []
        self.transcript = transcript

    def __enter__(self):
        qemu = ota_qemu.find_qemu()
        port = ota_qemu._free_port()
        cmd = [
            qemu,
            "-machine", "q35",
            *ota_qemu._qemu_accel_args(qemu),
            "-cpu", "qemu64,+rdrand",
            "-m", "1024M",
            "-device", "piix3-ide,id=ide",
            "-drive", f"format=raw,file={IMAGE},if=none,id=bootd,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
            "-vga", "none",
            "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
            "-display", "none",
            "-no-reboot",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={port},server=on,wait=off",
            "-serial", "chardev:ser0",
            "-drive", f"format=raw,file={DATA},if=none,id=datad",
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        ]
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
        )

        def reader():
            for line in self.proc.stdout:
                self.lines.append(line.rstrip("\n"))

        import threading

        threading.Thread(target=reader, daemon=True).start()
        self.sock = ota_qemu._connect_serial(port)
        if self.sock is None:
            self.proc.terminate()
            raise RuntimeError("the guest's console never answered")
        threading.Thread(
            target=ota_qemu._drain_console, args=(self.sock, self.lines), daemon=True
        ).start()
        self.wait_for(
            lambda ls: ota_qemu.LAUNCHER_MARKER in "\n".join(ls), BOOT_TIMEOUT, "the launcher"
        )
        return self

    def __exit__(self, *_exc):
        try:
            self.sock.sendall(b"SHUTDOWN\n")
        except Exception:
            pass
        time.sleep(2)
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.transcript.append("\n".join(self.lines))
        return False

    def wait_for(self, predicate, timeout, label):
        end = time.time() + timeout
        while time.time() < end:
            if predicate(self.lines):
                return True
            time.sleep(0.25)
        raise RuntimeError(f"timeout waiting for {label}")

    def answers(self):
        return sum("END OF ANSWER" in line for line in self.lines)

    def model_state(self):
        """The publication state the listing reported for the model.

        WHY the newest line wins: the console log holds every boot's answers,
        and the state this boot reports is the last one it said.
        """
        for line in reversed(self.lines):
            if f"[AGENT_MGR] MODEL LIST : {MODEL}\t" in line:
                parts = line.split("\t")
                if len(parts) > 1:
                    return parts[1]
        return None

    def run(self, command, label):
        before = self.answers()
        mark = len(self.lines)
        self.sock.sendall((command + "\n").encode())
        self.wait_for(lambda ls: self.answers() > before, ANSWER_TIMEOUT, label)
        for line in self.lines[mark:]:
            if "[AGENT_MGR] MODEL" in line or "[MODELS]" in line or "[storaged]" in line:
                log(line)


def main():
    ensure_image()
    ensure_data_disk()
    transcript = []
    try:
        with Boot(transcript) as boot:
            boot.run("MODEL LIST", "the first listing")
            first = boot.model_state()
            log(f"first boot reports {MODEL} as {first}")
            if first != "installed":
                raise RuntimeError(
                    f"the provisioned model was not published at boot (state: {first})"
                )

        with Boot(transcript) as boot:
            boot.run("MODEL LIST", "the listing after the reboot")
            second = boot.model_state()
            log(f"second boot reports {MODEL} as {second}")
            if second != "installed":
                raise RuntimeError(
                    f"the publication did not survive the reboot (state: {second})"
                )
            boot.run(f"MODEL UNINSTALL {MODEL}", "the removal")

        with Boot(transcript) as boot:
            boot.run("MODEL LIST", "the listing after the revocation")
            third = boot.model_state()
            log(f"third boot reports {MODEL} as {third}")
            if third != "absent":
                raise RuntimeError(
                    f"the revocation did not survive the reboot (state: {third})"
                )
    finally:
        # WHY the log is written on every path: a run that fails is the run
        # whose console output says why.
        with open(LOG, "w", encoding="utf-8") as handle:
            handle.write("\n\n".join(transcript))
    log("model publication reboot persistence: PASS")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        log(f"model publication reboot persistence: FAIL ({exc})")
        raise SystemExit(1)
