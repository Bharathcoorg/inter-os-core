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

WHY the builder checks freshness and not only existence: the code under test
-- the durable trust ledger and its restore -- lives in the image's userspace.
An image left over from an earlier commit boots a guest that never had the
behaviour, and the journey then fails on a device that cannot contain the fix.
The first execution of this journey did exactly that: it ran against an image
built twenty-one commits before the ledger existed, so no trust-record log
could ever appear. `ensure_image` now compares the provenance sidecar's source
tree hash with the tree this checkout holds and rebuilds when they differ.

WHY the storage service's ledger logs are waited for and not scanned: the
record and the withdrawal are written asynchronously -- the ledger write can
reach the console after the verb's answer -- so a point-in-time scan taken the
instant the answer lands can miss a record the device is still writing.
Waiting for the line observes the same guarantee without the race; a line that
never arrives still fails the journey.

WHY the journey's model is the catalogue's admitted embedding model and not
kokoro-82m: the load leg's guarantee -- "the gate admits the decision" --
needs a model the platform can actually make resident. kokoro-82m is a TTS
text encoder: its GGUF declares no `kokoro.attention.key_length`, so the LOAD
verb's geometry walk refuses it ("the model's file states no geometry this
platform can read") whatever the trust state, and the catalogue itself says
the pair "may be installed and listed but cannot speak yet". Trust
persistence is the guarantee under test, and a model whose geometry the
platform cannot admit would make the boot-2 resident check unachievable for a
reason that has nothing to do with trust. embeddinggemma-2-q4kxl is the
catalogue's admitted embedding model, it declares the full geometry the LOAD
verb reads, and the host copy of its bytes hashes to the catalogue's own
digest -- so the device measures the same identity the journey installs.

Status: RUN against real QEMU -- the verdict this journey prints is
"model trust reboot persistence: PASS". The increment that added it left it
WRITTEN, NOT RUN (no QEMU was available at the time); its executions then
exposed, in order: a stale boot image -- one built twenty-one commits before
the durable ledger existed, which the freshness check above now prevents; the
storage service's `format!` report lines, which aborted storaged because the
service holds no heap capability (fixed by the stack-buffer logger in the
ledger section); and the model choice itself, replaced above. One further
execution met a data disk altered between provisioning and boot by a
host-level anomaly outside this journey's control -- a fresh provisioning of
the same disk imported normally, and the provisioning verification is
unchanged. The host-runnable halves of the same guarantees are the
`trust_persistence_tests` module in `userspace/system-service/src/lib.rs`.

The test needs the debug-control-plane image (the console channel is compiled
out of production images) and builds it when it is missing or stale.
"""

import json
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
# WHY this model: the catalogue's admitted embedding model, with the full
# geometry the LOAD verb's walk requires; see the module docstring. The host
# copy of the file hashes to the catalogue's own digest for this entry, so
# the device's install measurement and the catalogue agree on one identity.
MODEL = "embeddinggemma-2-q4kxl"
MODEL_FILE = os.path.join(ROOT, "models", "embeddinggemma-2-UD-Q4_K_XL.gguf")
MODEL_PATH = f"/storage/models/{MODEL}.gguf"
BOOT_TIMEOUT = 900
ANSWER_TIMEOUT = 300
# WHY the install and the load get a wider budget than the listing: both walk
# the model's metadata through the kernel's bounded reads, and under TCG that
# walk is minutes, while a listing reads the registry record alone.
VERB_TIMEOUT = 900
# WHY a timeout carries the console's own tail: the lines that explain a dead
# or stuck service are the ones no wait was looking for -- a kernel panic line,
# a task-exit line, the last words of the task that died. A failure that
# reports only the awaited fragment's absence says what was missing, not what
# happened, and the next reader has to rerun the journey to find out. The full
# transcript still lands in LOG on every path; this is the part that makes the
# failure self-explanatory in the run's own output.
TAIL_LINES = 40


def log(message):
    print(message, flush=True)


def console_tail(lines, count=TAIL_LINES):
    """The last `count` raw console lines, untagged and panic lines included."""
    tail = lines[-count:]
    if not tail:
        return "        (the console carried no lines)"
    return "\n".join(f"        | {line}" for line in tail)


def dump_interfs_state(reason):
    """States what the data disk's InterFS region holds, as the tool's reader sees it.

    WHY this is in the journey: the provisioning tool verifies its own write, so
    a run that fails after provisioning cannot tell, from the run's output
    alone, whether the disk holds what the tool said it wrote. This dump reads
    the disk back through the tool's independent reader -- the superblock's
    geometry and every inode record -- at the moments a failure needs them:
    right after provisioning (what the guest was given) and after the run
    (what the guest left behind). A disk that was handed over whole and read
    differently by the guest is a different fault from a disk that was never
    written whole, and the run's own output has to say which one happened.
    """
    try:
        import model_provisioning as mp

        with mp.SectorDevice(DATA) as device:
            image = mp.InterFsImage(device)
            layout = image.mount()
            log(
                f"[disk-state:{reason}] superblock: region={layout['region_sectors']} "
                f"bitmap_lba={layout['bitmap_lba']}+{layout['bitmap_sectors']} "
                f"inode_lba={layout['inode_lba']}+{layout['inode_sectors']} "
                f"data_start={layout['data_start']} data_sectors={layout['data_sectors']}"
            )
            if not image.inodes:
                log(f"[disk-state:{reason}] the inode table holds no files")
            for path, inode in sorted(image.inodes.items(), key=lambda item: item[1]["index"]):
                log(
                    f"[disk-state:{reason}] inode {inode['index']}: {path} "
                    f"size={inode['file_size']} start={inode['start_sector']} "
                    f"count={inode['sector_count']}"
                )
    except Exception as exc:  # noqa: BLE001 -- a dump must never fail the run
        log(f"[disk-state:{reason}] the data disk could not be read: {exc}")


def ensure_image():
    """Builds the debug-control-plane image when it is missing or stale."""
    if os.path.exists(IMAGE) and _image_is_current():
        return
    env = dict(os.environ)
    env["INTEROS_DEBUG_CONTROL_PLANE"] = "1"
    log("building the debug-control-plane image")
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "interos.py"), "build", "demo"],
        cwd=ROOT, env=env, check=True, timeout=1800,
    )


def _image_is_current():
    """Whether the boot image was built from the source this journey tests.

    WHY the provenance sidecar's source tree hash is the test: it is the
    digest the build itself recorded for the kernel, boot, userspace and apps
    trees it compiled, so it answers "do these bytes come from this source"
    directly. A missing sidecar, a build without the debug control plane (the
    console channel this journey drives is compiled out of production
    images), or a different tree hash all mean the image cannot vouch for
    itself, and the honest answer is to rebuild rather than to boot a guest
    that predates the behaviour under test.
    """
    try:
        with open(IMAGE + ".provenance.json", encoding="utf-8") as handle:
            manifest = json.load(handle)
        if not manifest.get("build", {}).get("debug_control_plane"):
            return False
        import image_provenance  # tools/ sits on sys.path above

        recorded = manifest.get("git", {}).get("source_tree_sha256")
        return bool(recorded) and recorded == image_provenance.compute_source_tree_hash()
    except (OSError, ValueError):
        return False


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
    # WHY the file is removed first: --overwrite rewrites in place, and an
    # in-place rewrite leaves whatever a previous guest run committed in the
    # disk's unused range -- the run-4 anomaly saw exactly that residue
    # ({manifest + .vfs.commit + no payload spill}) and the kernel rightly
    # refused it. Removing the file makes "provisioned every run" literal:
    # the tool creates a fresh disk, and no prior-run inode, commit container,
    # or spill can survive into the boot under test.
    if os.path.exists(DATA):
        os.remove(DATA)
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
        raise RuntimeError(
            f"timeout waiting for {label}\n{console_tail(self.lines)}"
        )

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

    def wait_for_said(self, fragment, timeout, failure):
        """Waits until this boot's console carries the fragment, or raises.

        WHY a wait and not a point-in-time scan: the storage service records
        and withdraws trust decisions asynchronously -- the ledger write can
        reach the console after the verb's answer -- so a scan taken the
        instant the answer lands can miss a record the device is still
        writing. Waiting for the line observes the same guarantee without
        the race; a line that never arrives still fails the journey.

        WHY the failure carries the console's tail: a trust line that never
        arrives usually means the service that writes it died while working,
        and the lines that say so -- a panic, a task exit, a restart banner --
        are the ones this wait was not looking for. Appending the raw tail
        (untagged and panic lines included) makes the failure self-explanatory
        instead of a rerun; the assertion itself is unchanged.
        """
        end = time.time() + timeout
        while time.time() < end:
            if any(fragment in line for line in self.lines):
                return
            time.sleep(0.25)
        raise RuntimeError(f"{failure}\n{console_tail(self.lines)}")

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
    # WHY the disk is stated here: everything below assumes the guest was
    # handed the disk the tool verified. If the first boot cannot find the
    # provisioned model, this dump is what says whether the disk held it at
    # the moment QEMU was launched.
    dump_interfs_state("after-provisioning")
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
            # WHY the wait: the record is written by the storage service
            # after the install answer, so the line can land after it.
            boot.wait_for_said(
                f"recorded the trust decision for {MODEL_PATH}",
                ANSWER_TIMEOUT,
                "the storage service did not record the trust decision in "
                "the durable trust ledger",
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
            # WHY the wait: the withdrawal is written by the storage service
            # as it revokes the publication, after the removal answer.
            boot.wait_for_said(
                f"removed the durable trust record for {MODEL_PATH}",
                ANSWER_TIMEOUT,
                "the storage service did not withdraw the trust record "
                "with the revoked publication",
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
        # WHY the disk is stated after the run too: the guest writes its own
        # state to this disk while it runs, so the post-run dump is what the
        # guest left behind -- the other half of the before/after pair.
        dump_interfs_state("after-run")
    log("model trust reboot persistence: PASS")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        log(f"model trust reboot persistence: FAIL ({exc})")
        raise SystemExit(1)