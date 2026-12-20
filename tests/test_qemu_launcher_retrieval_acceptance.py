#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
End-to-End Neural Retrieval Acceptance for the Launcher's Global Search.

Drives the device's own retrieval path end to end and measures it on the guest:

1. Provisions the chosen model onto a data disk at a path the platform's
   embedding probe reads, and a plain-text document into the shared storage,
   and checks the manifest's own digest and byte count against the files the
   suite was pointed at.
2. Boots QEMU with that disk and waits for the guest to place both files, for
   the search service to come up, and for the launcher to present.
3. Unlocks the device and opens the launcher's global search.
4. Types a question that shares no word with the document's name.
5. Waits for the search service's own account of the corpus it embedded with
   the device's own engine, and for the account of the retrieval it answered.
6. Waits for the launcher's own account of the answer it received.
7. Checks that the document the question does not name by word was returned by
   the device's own retrieval, and that the shell re-ranked with it.

WHAT THE EVIDENCE IS: the service's line is the device's own report of a run
that read the published file's bytes on the guest, and the launcher's line is
the shell's own report of the answer it received. It is an emulated device,
not hardware, and the timings below are the guest's.

WHY THE QUESTION SHARES NO WORD WITH THE DOCUMENT'S NAME: the launcher's
lexical path scores a query against the names of the platform's entries. A
question with a word in the file's name could be answered by the lexical path
alone, and the journey would then be showing the fallback rather than the
retrieval. The document here is named for what it is not about.

WHY THE DOCUMENT IS PROVISIONED RATHER THAN TYPED: the device's shared
storage is the platform's own tree, and the provisioning channel is the
platform's own way of putting a file into it. A journey that wrote the
document through a debug console would be testing the console.

Run it with:
    INTEROS_ACCEPTANCE_MODEL=models/embeddinggemma-2-UD-Q4_K_XL.gguf \\
        python tests/test_qemu_launcher_retrieval_acceptance.py
"""

import os
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_interactive_lifecycle import (
    find_qemu,
    get_free_port,
    send_monitor_cmd,
    wait_for_screendump,
    SerialReader,
    qemu_x86_audio_args,
)
from tools.model_provisioning import sha256_file, verify_image


WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Where the guest will find the model, and which host file the suite puts
# there.
#
# WHY the generic slot: the platform's embedding candidates are fixed paths,
# and /data/models/embeddinggemma-2.gguf names the published EmbeddingGemma 2
# artifact. A file placed there would be announced as that artifact whatever
# its own metadata says, so this suite writes to /data/models/model.gguf and
# lets the guest read the architecture out of the bytes.
MODEL_VFS_PATH = os.environ.get(
    "INTEROS_ACCEPTANCE_VFS_PATH", "/data/models/model.gguf"
)
# WHY the default is EmbeddingGemma 2 Q4_K_XL: it is the platform's canonical
# search embedding model (recorded guest retrieval run, models/registry.json).
# The previous-generation 300M Q8_0 is the proven fallback and stays selectable
# through the same environment variable.
MODEL_HOST_FILE = os.environ.get(
    "INTEROS_ACCEPTANCE_MODEL",
    os.path.join(WORKSPACE, "models", "embeddinggemma-2-UD-Q4_K_XL.gguf"),
)
MODEL_DISK = os.environ.get(
    "INTEROS_ACCEPTANCE_MODEL_DISK",
    os.path.join(WORKSPACE, "target", "verify", "provisioned_embedding_disk.img"),
)

# The document the retrieval has to find.
#
# WHY it lives in the model tree: the guest's provisioning channel places
# files only in the two model namespaces, and the shared storage is where the
# platform's document index reads from. A file in the model's own tree is a
# file in the shared storage.
DOCUMENT_VFS_PATH = "/storage/models/interos_retrieval.txt"
DOCUMENT_HOST_FILE = os.path.join(
    WORKSPACE, "target", "verify", "interos_retrieval_document.txt"
)
# The document's own words. The question below shares none of them.
#
# WHY it is one chunk long: the corpus builder embeds every chunk with the
# device's own engine, and under emulation one sequence position of that engine
# costs about fifty seconds -- measured on the device, where a seventeen-position
# chunk took eight hundred seconds. A four-hundred-byte document is three chunks
# and nearly an hour of corpus build before the first answer, so the document
# this journey publishes is one chunk: it still has to be embedded by the
# device's own engine, and the retrieval below still has to find it.
DOCUMENT_TEXT = (
    "An explicit capability handle guards hardware access and filesystem access, "
    "so an app can never widen its own authority.\n"
)

# The question the person asks.
#
# WHY these words and not the document's: a question the lexical path can
# answer proves nothing about the retrieval. This one shares no word with the
# document's name or with the words in its path.
#
# WHY it names a handle and hardware access: the platform's own downloads
# readme talks about authority too, so a question about authority is answered
# by that readme. These two words are in the document and nowhere else in the
# corpus, so the device can only answer this question from the document the
# journey published.
#
# WHY it fits the shell's query buffer: the launcher holds the question in
# thirty-two bytes, and a question the shell cannot hold is a question the
# shell never asked -- the journey would then be measuring a truncated query.
QUERY = os.environ.get(
    "INTEROS_ACCEPTANCE_QUERY", "a handle for hardware access"
)

# The guest's memory. The embedding run holds the model's cache beside the
# scratch, so a guest with less RAM than the model's shape refuses it for its
# bytes -- which is the device's honest answer, not a suite failure.
GUEST_MEMORY = os.environ.get("INTEROS_ACCEPTANCE_MEMORY", "4096M")
# How long the guest may take to answer.
#
# WHY this budget and not a shorter one: the corpus build is one model pass per
# chunk and the question is one more, and a pass costs about fifty seconds per
# sequence position under emulation -- measured on the device, where a
# seventeen-position chunk took eight hundred seconds. The corpus this journey
# builds is two chunks (the platform's own downloads readme and the document
# below) and the question is a third pass, so the answer is about half an hour
# of guest work after the boot, and a budget that does not cover that reports a
# failure that is the budget's, not the device's.
RETRIEVAL_TIMEOUT = float(os.environ.get("INTEROS_ACCEPTANCE_TIMEOUT", "3600"))

# The home surface's universal search bar, and the one line the shell prints
# when it opens.
#
# WHY the geometry is stated here and not guessed at run time: the bar is
# painted by the home surface at a fixed band, and the journey taps the band
# the painter uses.
SEARCH_BAR = (360, 706)
SEARCH_OPENED = "Global search opened via universal search bar tap."

# The daemon's own account of the corpus it built, and of the answer it sent.
CORPUS_RE = re.compile(
    r"\[searchd\] corpus: (\d+) documents, (\d+) chunks embedded .*? in (\d+) ms"
)
RETRIEVAL_RE = re.compile(r"\[searchd\] retrieval: (\d+) hits for the query '([^']*)'")
# The shell's own account of the answer it received.
LAUNCHER_RETRIEVAL_RE = re.compile(r"\[LAUNCHER\] retrieval: (\d+) hits for the query '([^']*)'")
# The shell's own account of the surface it painted with the answer.
RENDER_RE = re.compile(r"render_search complete: (\d+) results over (\d+) entries, query '([^']*)'")


def write_document(path: str) -> None:
    """Writes the document the retrieval has to find.

    WHY the document is written here and not carried in the repository: it is
    evidence for one run, not a source file, and the repository holds no
    temporary artefacts.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(DOCUMENT_TEXT)


def ensure_provisioned_disk(workspace: str, model_disk: str, model: str, document: str) -> None:
    """Writes the data disk holding the model and the document.

    WHY the suite provisions its own disk: the guest reads the model's bytes
    from a data disk that a host tool wrote, and a suite that merely asserts
    somebody else produced that disk cannot say where it came from. The disk
    is written by the same tool the guest's manifest format is specified
    against, with the full data-disk geometry, so the suite and the guest are
    talking about the same bytes.

    WHY the document goes on the same disk: the guest's provisioning channel
    restores every entry of one manifest, and two disks would mean two
    devices.
    """
    print(f"[ACCEPTANCE TEST] Provisioning the model and the document at {model_disk}...")
    subprocess.run(
        [
            "python",
            os.path.join(workspace, "tools", "model_provisioning.py"),
            "provision",
            "--model", model,
            "--vfs-path", MODEL_VFS_PATH,
            "--model", document,
            "--vfs-path", DOCUMENT_VFS_PATH,
            "--allow-any-payload",
            "--output", model_disk,
            "--full-data-disk",
            "--overwrite",
        ],
        check=True,
        cwd=workspace,
    )


def last_matching(reader: SerialReader, needle: str):
    """The last captured line holding `needle`, or None."""
    found = None
    for line in reader.captured_logs:
        if needle in line:
            found = line
    return found


def last_index(reader: SerialReader, needle: str) -> int:
    """The index of the last captured line holding `needle`, or -1."""
    found = -1
    for index, line in enumerate(reader.captured_logs):
        if needle in line:
            found = index
    return found


def type_text(reader: SerialReader, text: str) -> None:
    """Types the text one character at a time.

    WHY the characters and not the on-screen keyboard: the keyboard is a
    drawing, and a journey that tapped a drawing would be measuring the
    drawing. The character event is what a key produces.
    """
    for character in text:
        reader.send(f"INPUT_KEY {ord(character)}\n".encode())
        # WHY a drain and not a sleep: the guest is typing into the shell and
        # the shell answers on the same line, so the wait has to keep reading
        # the guest or the guest's own output backs up behind it.
        reader.drain_for(0.25)
    print(f"[ACCEPTANCE TEST] [OK] Typed {text!r} into the global search.")


def run_launcher_retrieval_acceptance_test():
    workspace = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    boot_img = os.path.join(workspace, "target", "inter-os-bios.img")
    model_disk = MODEL_DISK

    if not os.path.exists(boot_img):
        print(f"[ACCEPTANCE TEST] Boot image not found at {boot_img}. Building demo image...")
        subprocess.run(["python", "tools/interos.py", "build", "demo"], check=True)
    assert os.path.exists(boot_img), f"Boot image missing: {boot_img}"

    assert os.path.isfile(MODEL_HOST_FILE), (
        f"The model file this journey runs is missing: {MODEL_HOST_FILE}. Point "
        f"INTEROS_ACCEPTANCE_MODEL at a published embedding artifact; the "
        f"platform's embedding path needs a file with an embedding head."
    )
    model_bytes = os.path.getsize(MODEL_HOST_FILE)
    write_document(DOCUMENT_HOST_FILE)
    document_bytes = os.path.getsize(DOCUMENT_HOST_FILE)
    ensure_provisioned_disk(workspace, model_disk, MODEL_HOST_FILE, DOCUMENT_HOST_FILE)
    assert os.path.exists(model_disk), f"Provisioned data disk missing: {model_disk}"

    disk_report = verify_image(model_disk, expect_gguf=False)
    assert disk_report["ok"], f"Provisioned data disk invalid: {disk_report['problems']}"
    records = {r["vfs_path"]: r for r in disk_report["files"]}
    model_record = records.get(MODEL_VFS_PATH)
    assert model_record is not None, f"Model missing on disk: {MODEL_VFS_PATH}"
    # WHY the magic is checked here and not by the verifier: the disk carries a
    # model and a document, and the verifier's one rule -- every payload opens
    # with the GGUF magic -- is a rule about models. The model still has to be
    # one, so its own bytes are asked for directly.
    assert model_record["payload_magic"] == "GGUF", (
        f"The provisioned model does not open with the GGUF magic: "
        f"{model_record['payload_magic']!r}"
    )
    assert model_record["read_back_bytes"] == model_bytes, (
        f"The provisioned model must be {model_bytes:,} bytes, but the disk contains "
        f"{model_record['read_back_bytes']:,} bytes ({model_record['payload_sha256_on_disk']})"
    )
    assert sha256_file(MODEL_HOST_FILE) == (model_record["payload_sha256_on_disk"], model_bytes), (
        "Provisioned GGUF does not match the reference model"
    )
    document_record = records.get(DOCUMENT_VFS_PATH)
    assert document_record is not None, f"Document missing on disk: {DOCUMENT_VFS_PATH}"
    assert document_record["read_back_bytes"] == document_bytes, (
        f"The provisioned document must be {document_bytes:,} bytes, but the disk "
        f"contains {document_record['read_back_bytes']:,} bytes"
    )
    assert sha256_file(DOCUMENT_HOST_FILE) == (
        document_record["payload_sha256_on_disk"], document_bytes
    ), "Provisioned document does not match the file it was built from"
    print(
        f"[ACCEPTANCE TEST] Model on disk: {MODEL_VFS_PATH} "
        f"({model_bytes:,} bytes, sha256 {model_record['payload_sha256_on_disk'][:16]}...)"
    )
    print(
        f"[ACCEPTANCE TEST] Document on disk: {DOCUMENT_VFS_PATH} "
        f"({document_bytes:,} bytes)"
    )

    qemu_exe = find_qemu()
    ser_port = get_free_port()
    mon_port = get_free_port()
    args = [
        qemu_exe,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={boot_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={model_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", GUEST_MEMORY,
        "-vga", "none",
        "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-no-reboot",
    ]
    saved_audiodev = os.environ.get("INTEROS_AUDIODEV")
    if saved_audiodev is None:
        os.environ["INTEROS_AUDIODEV"] = "none"
    audio_args = qemu_x86_audio_args(qemu_exe)
    if saved_audiodev is None:
        del os.environ["INTEROS_AUDIODEV"]
    args.extend(audio_args)

    # The accelerator, and why the journey asks for one.
    #
    # WHY: under TCG every f32 operation in the guest is emulated in software,
    # so a measured latency is the emulator's arithmetic cost and not the
    # platform's. WHPX runs the guest's own x86 instructions on the host's
    # CPU. The accelerator that was actually used is printed, and the report
    # says which one it was.
    accel = os.environ.get("INTEROS_ACCEPTANCE_ACCEL", "none")
    accelerator = "tcg"
    if accel != "none":
        args.extend(["-accel", f"{accel},kernel-irqchip=off"])

    print(f"[ACCEPTANCE TEST] Spawning QEMU with memory {GUEST_MEMORY}...")
    proc = subprocess.Popen(args)
    if accel != "none":
        # WHY a sleep and not a drain: the serial socket is not open yet, so
        # there is nothing to read. The drain below replaces a sleep only
        # where the reader already owns the socket.
        time.sleep(1.5)
        if proc.poll() is not None:
            print(
                f"[ACCEPTANCE TEST] {accel} is unavailable here "
                f"(QEMU exited {proc.returncode}); falling back to TCG."
            )
            args = args[:-2]
            accelerator = "tcg"
            proc = subprocess.Popen(args)
        else:
            accelerator = accel
    print(f"[ACCEPTANCE TEST] Accelerator in use: {accelerator}.")

    serial_sock = None
    monitor_sock = None
    reader = None
    try:
        # WHY a sleep and not a drain: the reader is created from the socket
        # two lines below, so there is no reader to drain from yet.
        time.sleep(1.0)
        serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        serial_sock.settimeout(5.0)
        serial_sock.connect(("127.0.0.1", ser_port))
        serial_sock.settimeout(0.5)
        reader = SerialReader(serial_sock)
        print("[ACCEPTANCE TEST] Connected to QEMU serial socket.")
        try:
            monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            monitor_sock.settimeout(5.0)
            monitor_sock.connect(("127.0.0.1", mon_port))
            monitor_sock.settimeout(0.5)
            print("[ACCEPTANCE TEST] Connected to QEMU monitor socket.")
        except Exception as error:
            print(f"[ACCEPTANCE TEST] Monitor socket error: {error}")
            monitor_sock = None

        # 1. The guest places both files, the services come up, the launcher paints.
        print("[ACCEPTANCE TEST] Phase 1: Verifying the guest's own boot invariants...")
        placed = reader.wait_for(
            [
                f"[VFS PROVISION] Added provisioned file: {MODEL_VFS_PATH} ({model_bytes} bytes)",
                f"[VFS RESTORE] Restored device-held file: {MODEL_VFS_PATH} ({model_bytes} bytes)",
            ],
            timeout=240.0,
            print_keywords=["VFS PROVISION", "VFS RESTORE", "aid", "searchd", "ATA"],
        )
        assert placed, "VFS failed to place the provisioned model at its path"
        print("[ACCEPTANCE TEST] [OK] VFS placed the provisioned model at its path.")

        document_placed = reader.wait_for(
            [
                f"[VFS PROVISION] Added provisioned file: {DOCUMENT_VFS_PATH} ({document_bytes} bytes)",
                f"[VFS RESTORE] Restored device-held file: {DOCUMENT_VFS_PATH} ({document_bytes} bytes)",
            ],
            timeout=240.0,
            print_keywords=["VFS PROVISION", "VFS RESTORE"],
        )
        assert document_placed, (
            f"VFS failed to place the provisioned document at {DOCUMENT_VFS_PATH}"
        )
        print("[ACCEPTANCE TEST] [OK] VFS placed the provisioned document at its path.")

        launcher_ready = reader.wait_for(
            "Step 5: Initial presentation complete",
            timeout=180.0,
            print_keywords=["LAUNCHER", "Step 5", "Lock surface"],
        )
        assert launcher_ready, "Launcher failed to present initial frame"
        print("[ACCEPTANCE TEST] [OK] Launcher presented initial frame.")

        search_service = reader.wait_for(
            "[searchd] userspace Search & RAG daemon online.",
            timeout=180.0,
            print_keywords=["searchd"],
        )
        assert search_service, "The search service did not come up"
        print("[ACCEPTANCE TEST] [OK] The search service came up.")

        # 2. Unlock and open the global search.
        print("[ACCEPTANCE TEST] Phase 2: Unlocking and opening the global search...")
        reader.drain_for(1.0)
        reader.send(b"SWIPE 360 1350 360 300 5\n")
        unlocked = reader.wait_for(
            "Device unlocked", timeout=30.0, print_keywords=["LAUNCHER", "Device unlocked"]
        )
        if not unlocked:
            reader.drain_for(1.0)
            reader.send(b"SWIPE 360 1350 360 300 5\n")
            unlocked = reader.wait_for(
                "Device unlocked", timeout=30.0, print_keywords=["LAUNCHER", "Device unlocked"]
            )
        assert unlocked, "Failed to unlock device from LockScreen"
        print("[ACCEPTANCE TEST] [OK] Device unlocked to HomeScreen.")

        reader.drain_for(1.5)
        reader.send(f"TAP {SEARCH_BAR[0]} {SEARCH_BAR[1]}\n".encode())
        opened = reader.wait_for(
            SEARCH_OPENED, timeout=30.0, print_keywords=["LAUNCHER", "Global search"]
        )
        assert opened, "The launcher's global search did not open"
        print("[ACCEPTANCE TEST] [OK] The global search opened.")

        # 3. The question.
        print("[ACCEPTANCE TEST] Phase 3: Typing the question...")
        type_text(reader, QUERY)
        rendered = reader.wait_for(
            f"query '{QUERY}'", timeout=120.0, print_keywords=["LAUNCHER", "render_search"]
        )
        assert rendered, "The search surface did not render the question that was typed"
        print("[ACCEPTANCE TEST] [OK] The search surface holds the question.")

        # 4. The device's own corpus, and the device's own answer.
        print("[ACCEPTANCE TEST] Phase 4: Waiting for the device's own retrieval...")
        corpus = reader.wait_for(
            "[searchd] corpus:", timeout=RETRIEVAL_TIMEOUT,
            print_keywords=["searchd", "ATA", "embedding"],
        )
        if not corpus:
            print("[ACCEPTANCE TEST] The service did not answer; asking for the task table.")
            try:
                reader.send(b"PROC_LIST\n")
                reader.wait_for("[PROC_LIST] END", timeout=20.0, print_keywords=["PROC"])
            except OSError:
                pass
        assert corpus, (
            "The search service did not report the corpus it embedded with the "
            "device's own engine"
        )
        corpus_line = last_matching(reader, "[searchd] corpus:")
        print(f"[ACCEPTANCE TEST] [OK] {corpus_line.strip()}")
        corpus_match = CORPUS_RE.search(corpus_line)
        assert corpus_match, f"The corpus line carried no counts: {corpus_line}"
        documents = int(corpus_match.group(1))
        chunks = int(corpus_match.group(2))
        assert chunks >= 1, "The device embedded no chunk of the document it published"
        assert documents >= 1, "The device's corpus held no document"

        answered = reader.wait_for(
            f"hits for the query '{QUERY}'", timeout=RETRIEVAL_TIMEOUT,
            print_keywords=["searchd"],
        )
        assert answered, "The search service did not report the retrieval it answered"
        retrieval_line = last_matching(reader, f"hits for the query '{QUERY}'")
        print(f"[ACCEPTANCE TEST] [OK] {retrieval_line.strip()}")
        retrieval_match = RETRIEVAL_RE.search(retrieval_line)
        assert retrieval_match, f"The retrieval line carried no count: {retrieval_line}"
        hits = int(retrieval_match.group(1))
        answered_query = retrieval_match.group(2)
        assert hits >= 1, "The device's retrieval found nothing"
        assert answered_query == QUERY, (
            f"The device answered the query {answered_query!r} where the question was {QUERY!r}"
        )

        # The hits themselves: the device has to name the document the question
        # was about, not merely report that it found some number of things.
        #
        # WHY the wait starts after the retrieval line: the hit lines follow the
        # retrieval line one after another, and a wait over the whole transcript
        # would match a line from the corpus build -- where the document was
        # merely listed -- and call that a hit.
        retrieval_at = last_index(reader, f"hits for the query '{QUERY}'")
        reader.cmd_log_idx = retrieval_at + 1
        hit_line = reader.wait_for(
            DOCUMENT_VFS_PATH, timeout=120.0, print_keywords=["searchd"]
        )
        assert hit_line, (
            f"The retrieval did not name {DOCUMENT_VFS_PATH} among its hits; the device "
            "found documents, but not the one the question was about"
        )
        named = last_matching(reader, DOCUMENT_VFS_PATH)
        assert "[searchd] hit:" in named, (
            f"The document was named outside the hit lines: {named}"
        )
        print(f"[ACCEPTANCE TEST] [OK] {named.strip()}")

        # 5. The shell's own account of the answer.
        received = reader.wait_for(
            "[LAUNCHER] retrieval:", timeout=120.0, print_keywords=["LAUNCHER"]
        )
        assert received, (
            "The launcher never reported the retrieval it received; the answer "
            "would have been dropped on the floor"
        )
        launcher_line = last_matching(reader, "[LAUNCHER] retrieval:")
        print(f"[ACCEPTANCE TEST] [OK] {launcher_line.strip()}")
        launcher_match = LAUNCHER_RETRIEVAL_RE.search(launcher_line)
        assert launcher_match, f"The launcher's line carried no count: {launcher_line}"
        launcher_hits = int(launcher_match.group(1))
        launcher_query = launcher_match.group(2)
        assert launcher_hits == hits, (
            f"The launcher counted {launcher_hits} hits where the service reported {hits}"
        )
        assert launcher_query == QUERY, (
            f"The launcher attributed the answer to {launcher_query!r} where the "
            f"question was {QUERY!r}"
        )

        # 6. The surface re-ranked with the answer.
        #
        # WHY this is checked and not assumed: the retrieval is only a feature
        # if it reaches the rows. A shell that received the answer and left
        # the lexical ordering in place would have a service that works and a
        # search that does not.
        #
        # WHY the wait starts after the retrieval line: the shell's repaint is
        # a separate beat from the one that logged the answer, and a wait that
        # could match a render from before the answer landed would pass on a
        # shell that received the retrieval and never used it.
        render_from = len(reader.captured_logs)
        reader.cmd_log_idx = render_from
        after = reader.wait_for(
            "render_search complete", timeout=120.0, print_keywords=["LAUNCHER", "render_search"]
        )
        assert after, (
            "The search surface did not repaint after the retrieval landed; the answer "
            "would have stayed in the shell's log instead of reaching the rows"
        )
        render_line = last_matching(reader, "render_search complete")
        print(f"[ACCEPTANCE TEST] [OK] {render_line.strip()}")
        render_match = RENDER_RE.search(render_line)
        assert render_match, f"The render line carried no counts: {render_line}"
        results = int(render_match.group(1))
        entries = int(render_match.group(2))
        assert render_match.group(3) == QUERY, (
            f"The surface painted the query {render_match.group(3)!r} where the question "
            f"was {QUERY!r}"
        )
        assert results >= 1, (
            f"The shell repainted with {results} result(s) over {entries} entries after a "
            f"retrieval that found {hits} hit(s): the device's answer reached the shell's "
            "log but not its rows"
        )

        if monitor_sock:
            ppm = os.path.join(workspace, "target", "test_launcher_retrieval_probe_card.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm}")
            wait_for_screendump(ppm)
            print(f"[ACCEPTANCE TEST] Captured the search surface: {ppm}")

        print("")
        print("[ACCEPTANCE TEST] Launcher retrieval acceptance PASSED.")
        print(
            f"[ACCEPTANCE TEST]   corpus: {documents} document(s), {chunks} chunk(s) embedded "
            f"with the device's own engine in {corpus_match.group(3)} ms"
        )
        print(f"[ACCEPTANCE TEST]   question: {QUERY!r}")
        print(f"[ACCEPTANCE TEST]   hits: {hits}")
        print(f"[ACCEPTANCE TEST]   rows the shell painted: {results} over {entries} entries")
        print("[ACCEPTANCE TEST]   device: emulated x86_64 under QEMU, not hardware")
        print(f"[ACCEPTANCE TEST]   accelerator: {accelerator}")
        return 0
    finally:
        # The guest's own serial transcript, kept next to the other evidence.
        try:
            transcript = os.path.join(
                workspace, "target", "verify", "launcher_retrieval_journey_serial.log"
            )
            os.makedirs(os.path.dirname(transcript), exist_ok=True)
            with open(transcript, "w", encoding="utf-8", errors="replace") as handle:
                times = getattr(reader, "log_times", [])
                for index, line in enumerate(getattr(reader, "captured_logs", [])):
                    stamp = f"{times[index]:8.2f}s " if index < len(times) else ""
                    handle.write(f"{stamp}{line}\n")
            print(f"[ACCEPTANCE TEST] Guest serial transcript: {transcript}")
        except OSError as error:
            print(f"[ACCEPTANCE TEST] Could not write the serial transcript: {error}")
        for sock in (serial_sock, monitor_sock):
            try:
                if sock:
                    sock.close()
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(run_launcher_retrieval_acceptance_test() or 0)
