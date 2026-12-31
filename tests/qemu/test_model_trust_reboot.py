# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Prove a model's trust decision survives a reboot, and a revocation survives it too.

This is the cross-reboot journey for the durable trust ledger (finding F-2).
The kernel publications, the catalogue and the registry state already survive
a reboot (`test_model_publication_reboot.py` proves that half); what did not
survive it was the trust decision the run gate reads, so after every reboot
the listing said "installed" while `MODEL LOAD` and every chat/generate answer
refused the same model. The fix persists the decision under `/data/models/
trust.state`, written by the storage service against the kernel's own measured
identity, and restores it at service start through the same verification a
fresh decision passes.

The journey, driven through the platform's own console channel:

  boot 1  MODEL LIST      -> the provisioned model is installed (the
                             publication is the kernel's durable fact)
          MODEL LOAD      -> refused: no trust decision exists on this disk
                             yet (trust is a decision, never automatic)
          MODEL INSTALL   -> the decision is made; the storage service
                             records it in the durable ledger
          MODEL LOAD      -> resident: the gate admits the decision
  boot 2  MODEL LIST      -> still installed
          MODEL LOAD      -> resident: THE F-2 ASSERTION -- the decision was
                             restored and re-validated, so the listing and
                             the gate agree without anyone re-making it
          MODEL UNINSTALL -> the publication is revoked and the ledger line
                             is withdrawn with it
  boot 3  MODEL LIST      -> absent
          MODEL LOAD      -> refused: the listing and the gate agree again

    python tests/qemu/test_model_trust_reboot.py

Status: WRITTEN, NOT RUN. No QEMU execution was performed for the increment
that added this test; the host-runnable halves of the same guarantees are the
`trust_persistence_tests` module in `userspace/system-service/src/lib.rs`.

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
DATA = os.path.join(ROOT, "target", "verify", "model-lifecycle", "trust-reboot-data.img")
LOG = os.path.join(ROOT, "target", "verify", "model-lifecycle", "trust-reboot.log")
MODEL = "kokoro-82m"
MODEL_FILE = os.path.join(ROOT, "models", "kokoro-82m.gguf")
MODEL_PATH = f"/storage/models/{MODEL}.gguf"
BOOT_TIMEOUT = 900
ANSWER_TIMEOUT = 300
# WHY the install and the load get a wider budget than the listing: both walk
# the model's metadata through the kernel's bounded reads, and under TCG that
# walk is minutes, while a listing reads the registry record alone.
VERB_TIMEOUT = 900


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

    WHY it is provisioned every run: the test installs, trusts, loads and then
    uninstalls the model, so a disk left over from an earlier run would start
    in a state the first boot's expectation does not describe -- and, worse,
    a leftover durable trust ledger would make the first boot's refusal
    expectation false for the wrong reason.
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
            "--vfs-path", MODEL_PATH,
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

        WHY the newest line wins: the console log holds every answer this boot
        gave, and the state the last listing reported is the state of the
        device this boot measured.
        """
        for line in reversed(self.lines):
            if f"[AGENT_MGR] MODEL LIST : {MODEL}\t" in line:
                parts = line.split("\t")
                if len(parts) > 1:
                    return parts[1].strip()
        return None

    def load_answer(self):
        """What the last `MODEL LOAD` answer said, in the device's own words.

        Returns one of `"resident"`, `"refused-untrusted"` or `None` when the
        boot never answered a load. WHY the classification is the platform's
        own sentences: "Model resident:" is what the gate answers when the
        re-validated trust admits the model, and "not installed on this
        device" is what it answers when no trust decision covers it -- the two
        answers are the whole contradiction this test is about.
        """
        for line in reversed(self.lines):
            if f"[AGENT_MGR] MODEL LOAD {MODEL}:" in line:
                if "Model resident:" in line:
                    return "resident"
                if "not installed on this device" in line:
                    return "refused-untrusted"
        return None

    def said(self, fragment):
        """Whether this boot's console ever carried the fragment."""
        return any(fragment in line for line in self.lines)

    def run(self, command, label, timeout=ANSWER_TIMEOUT):
        before = self.answers()
        mark = len(self.lines)
        self.sock.sendall((command + "\n").encode())
        self.wait_for(lambda ls: self.answers() > before, timeout, label)
        for line in self.lines[mark:]:
            if (
                "[AGENT_MGR] MODEL" in line
                or "[MODELS]" in line
                or "[storaged]" in line
                or "[aid]" in line
            ):
                log(line)


def main():
    ensure_image()
    ensure_data_disk()
    transcript = []
    try:
        # -- Boot 1: the publication is installed; the trust decision is made.
        with Boot(transcript) as boot:
            boot.run("MODEL LIST", "the first listing")
            first = boot.model_state()
            log(f"first boot reports {MODEL} as {first}")
            if first != "installed":
                raise RuntimeError(
                    f"the provisioned model was not published at boot (state: {first})"
                )

            # The honest baseline: trust is a decision, and this disk has
            # never made one. The load must refuse -- a gate that admitted an
            # undecided model would be the fabrication this fix forbids.
            boot.run(f"MODEL LOAD {MODEL}", "the first load", VERB_TIMEOUT)
            if boot.load_answer() != "refused-untrusted":
                raise RuntimeError(
                    "a model with no trust decision on this disk was not refused "
                    f"(load answered: {boot.load_answer()!r})"
                )

            # The decision: the install grants trust, and the storage service
            # records it in the durable ledger against the kernel's own
            # measured identity for the publication's generation.
            boot.run(f"MODEL INSTALL {MODEL}", "the install", VERB_TIMEOUT)
            if not boot.said(f"Model installed: {MODEL}"):
                raise RuntimeError("the device did not report the install")
            if not boot.said(f"recorded the trust decision for {MODEL_PATH}"):
                raise RuntimeError(
                    "the storage service did not record the trust decision in "
                    "the durable trust ledger"
                )

            boot.run(f"MODEL LOAD {MODEL}", "the load after the install", VERB_TIMEOUT)
            if boot.load_answer() != "resident":
                raise RuntimeError(
                    "the model the device just trusted did not become resident "
                    f"(load answered: {boot.load_answer()!r})"
                )

        # -- Boot 2: the reboot. THE F-2 ASSERTION lives here: the listing and
        # the gate must agree without anyone re-making the decision.
        with Boot(transcript) as boot:
            boot.run("MODEL LIST", "the listing after the reboot")
            second = boot.model_state()
            log(f"second boot reports {MODEL} as {second}")
            if second != "installed":
                raise RuntimeError(
                    f"the publication did not survive the reboot (state: {second})"
                )
            if not boot.said("restored") or not boot.said("trust decision"):
                raise RuntimeError(
                    "the inference service did not report restoring a trust "
                    "decision from the durable ledger at startup"
                )

            boot.run(f"MODEL LOAD {MODEL}", "the load after the reboot", VERB_TIMEOUT)
            if boot.load_answer() != "resident":
                raise RuntimeError(
                    "F-2: after the reboot the listing says installed but the "
                    "run gate refuses the model -- the trust decision did not "
                    f"survive the reboot (load answered: {boot.load_answer()!r})"
                )

            # The revocation withdraws the publication and the ledger line
            # together, so the next boot restores nothing for a model the
            # device no longer holds.
            boot.run(f"MODEL UNINSTALL {MODEL}", "the removal", VERB_TIMEOUT)
            if not boot.said(f"removed the durable trust record for {MODEL_PATH}"):
                raise RuntimeError(
                    "the storage service did not withdraw the trust record "
                    "with the revoked publication"
                )

        # -- Boot 3: the listing and the gate agree on absence.
        with Boot(transcript) as boot:
            boot.run("MODEL LIST", "the listing after the revocation")
            third = boot.model_state()
            log(f"third boot reports {MODEL} as {third}")
            if third != "absent":
                raise RuntimeError(
                    f"the revocation did not survive the reboot (state: {third})"
                )
            boot.run(f"MODEL LOAD {MODEL}", "the load after the revocation", VERB_TIMEOUT)
            if boot.load_answer() != "refused-untrusted":
                raise RuntimeError(
                    "the listing and the gate contradict after the revocation "
                    f"(load answered: {boot.load_answer()!r})"
                )
    finally:
        # WHY the log is written on every path: a run that fails is the run
        # whose console output says why.
        with open(LOG, "w", encoding="utf-8") as handle:
            handle.write("\n\n".join(transcript))
    log("model trust reboot persistence: PASS")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        log(f"model trust reboot persistence: FAIL ({exc})")
        raise SystemExit(1)