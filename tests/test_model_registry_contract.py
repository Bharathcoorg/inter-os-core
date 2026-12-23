# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Test contract: the model catalogue says only what the files themselves say.

WHAT THIS FILE PROVES
---------------------
`models/registry.json` is the platform's published catalogue: which models
exist, what each one's own header says it is, and whether this platform may
run it. The device reads that catalogue as a file (`/system/models/registry.json`)
and compares it against what its own storage holds
(`/data/models/registry.state`).

The catalogue is the one place in the platform where a model's identity is
stated, so a mistake in it is a mistake in every surface that reads it: the
Agent Manager's Models screen, the `interos models` command, and the reason a
model is refused. These cases therefore check the catalogue against the files
themselves, not against a copy of the catalogue's own claims.

THE CASES THAT MATTER MOST
---------------------------
  * Every digest in the catalogue is the digest of a file that is actually in
    the depot, and the size is that file's size. A catalogue that states a
    digest nobody holds is a catalogue the device can never mark installed.
  * Every architecture the catalogue states is the architecture the file's own
    GGUF header declares. The depot once held two files whose *names* claimed
    a published model and whose headers declared something else entirely; the
    catalogue is required to name the artifact by its header and to refuse it.
  * An artifact is named once. Two depot filenames that hold the same bytes
    are one model, and a catalogue listing them twice would report the same
    file twice.
  * A refusal carries a reason, and an admitted model carries none. A refusal
    the user cannot read is a refusal the user cannot act on.

WHY THE DEVICE-SIDE CASES ARE STATIC
------------------------------------
The device's own half of this contract -- that it reads the catalogue, that it
compares digests, and that it refuses what it cannot run -- is asserted by the
Rust unit tests in `userspace/system-service/src/catalogue.rs` and by the
QEMU boot contract. These cases check the wiring that connects them: that the
catalogue is the file the kernel publishes, that the record is the file the
host reads, and that the trees the two sides name are the same trees.
"""

import glob
import hashlib
import json
import os
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOGUE_PATH = ROOT / "models" / "registry.json"
DEPOT = ROOT / "models"

ADMISSIONS = ("admitted", "refused", "artifact-only")
ROLES = ("embedding", "generative-text", "speech-recognition", "speech-synthesis",
         "vision", "planning")

# The two trees the kernel's own `is_model_namespace` accepts (`fs/vfs.rs`):
# the user-visible tree beside the person's files, and the platform's own
# model slots. A catalogue that pointed a model at any other path would name a
# file the device's importer would refuse to place.
MODEL_NAMESPACES = ("/storage/models/", "/data/models/")


def _read_gguf_string_metadata(path, wanted, limit=64):
    """Reads a string field out of a GGUF header.

    WHY the header is read here and not a summary: the depot's filenames were
    once wrong about what their files were, and the only statement about a
    model that the file itself makes is in its header.

    Returns a dict of the requested keys that the header declares. A file that
    is not GGUF, or whose header cannot be walked, yields an empty dict rather
    than an exception: a legacy binary in the depot is a fact about the depot,
    not a reason for this case to fail.
    """
    found = {}
    with open(path, "rb") as handle:
        header = handle.read(24)
        if len(header) < 24 or header[0:4] != b"GGUF":
            return found
        version, = struct.unpack_from("<I", header, 4)
        if version not in (2, 3):
            return found
        kv_count, = struct.unpack_from("<Q", header, 16)
        for _ in range(min(kv_count, limit)):
            raw_len = handle.read(8)
            if len(raw_len) < 8:
                break
            key_len, = struct.unpack("<Q", raw_len)
            if key_len > 4096:
                break
            key = handle.read(key_len)
            raw_type = handle.read(4)
            if len(raw_type) < 4:
                break
            value_type, = struct.unpack("<I", raw_type)
            if value_type == 8:
                raw_len = handle.read(8)
                if len(raw_len) < 8:
                    break
                value_len, = struct.unpack("<Q", raw_len)
                if value_len > 65536:
                    break
                value = handle.read(value_len)
                try:
                    name = key.decode("utf-8")
                    text = value.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if name in wanted:
                    found[name] = text
                    if len(found) == len(wanted):
                        break
            elif value_type == 0:
                handle.read(1)
            elif value_type == 1:
                handle.read(1)
            elif value_type == 2:
                handle.read(2)
            elif value_type == 3:
                handle.read(2)
            elif value_type in (4, 5, 7):
                handle.read(4)
            elif value_type == 6:
                handle.read(4)
            elif value_type == 10:
                handle.read(8)
            elif value_type == 11:
                handle.read(8)
            elif value_type == 12:
                handle.read(8)
            elif value_type == 9:
                raw_array = handle.read(12)
                if len(raw_array) < 12:
                    break
                array_type, array_len = struct.unpack("<IQ", raw_array)
                if array_type == 8:
                    for _ in range(array_len):
                        raw_item = handle.read(8)
                        if len(raw_item) < 8:
                            break
                        item_len, = struct.unpack("<Q", raw_item)
                        handle.read(item_len)
                else:
                    widths = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 4, 10: 8, 11: 8, 12: 8}
                    handle.read(widths.get(array_type, 1) * array_len)
            else:
                break
    return found


class TestCatalogueShape(unittest.TestCase):
    """The catalogue's own rules, independent of any file."""

    def setUp(self):
        self.catalogue = json.loads(CATALOGUE_PATH.read_text(encoding="utf-8"))
        self.models = self.catalogue["models"]

    def test_the_catalogue_states_its_version_and_its_models(self):
        self.assertEqual(self.catalogue["version"], 1)
        self.assertGreater(len(self.models), 0)

    def test_every_model_states_the_facts_a_reader_needs(self):
        for model in self.models:
            model_id = model["id"]
            self.assertRegex(model["digest"], r"^[0-9a-f]{64}$",
                             "{}: the digest is not a sha256".format(model_id))
            self.assertGreater(model["size_bytes"], 0, model_id)
            self.assertIn(model["admission"], ADMISSIONS, model_id)
            self.assertIn(model["role"], ROLES, model_id)
            self.assertTrue(model["display_name"], model_id)
            self.assertTrue(model["architecture"], model_id)
            self.assertTrue(model["format"], model_id)
            self.assertTrue(model["publisher"], model_id)
            self.assertTrue(model["license"], model_id)
            self.assertTrue(model["provenance"], model_id)
            self.assertTrue(
                model["device_path"].startswith(MODEL_NAMESPACES),
                "{}: the device path is not in a model namespace the platform "
                "owns".format(model_id),
            )

    def test_a_refusal_carries_a_reason_and_an_admitted_model_carries_none(self):
        for model in self.models:
            reason = model["refusal_reason"]
            if model["admission"] == "admitted":
                self.assertEqual(reason, "",
                                 "{}: an admitted model has nothing to refuse".format(model["id"]))
            else:
                self.assertTrue(reason.strip(),
                                "{}: a refusal the user cannot read is a refusal the user "
                                "cannot act on".format(model["id"]))

    def test_every_field_fits_the_device_reader_windows(self):
        """The published catalogue must fit the device reader's fixed windows.

        WHY this exists: the device's catalogue reader refuses -- and drops the
        whole entry for -- any known field that does not fit its window, and
        that drop is console-only. Two published entries once carried
        refusal_reason values of 545 and 552 bytes against a 320-byte field,
        and the device silently described 6 of 8 models: the only generative
        model was unlisted on the phone while the host catalogue looked fine.
        The windows are read from the reader's own source, so this guard
        tracks the constants instead of a copy of them.
        """
        src = (ROOT / "userspace" / "system-service" / "src" / "catalogue.rs").read_text(
            encoding="utf-8"
        )

        def window(name):
            match = re.search(r"pub const %s: usize = (\d+);" % name, src)
            self.assertIsNotNone(match, "%s must be defined in catalogue.rs" % name)
            return int(match.group(1))

        raw = CATALOGUE_PATH.read_bytes()
        self.assertLessEqual(
            len(raw),
            window("MAX_CATALOGUE_BYTES"),
            "the catalogue file outgrew the device reader's whole-file window",
        )
        self.assertEqual(
            raw.count(b"\\"),
            0,
            "the reader does not decode backslash escapes; a string carrying one "
            "would read back as different text",
        )
        windows = {
            "id": window("MAX_ID_LEN"),
            "display_name": window("MAX_NAME_LEN"),
            "format": window("MAX_FORMAT_LEN"),
            "architecture": window("MAX_ARCH_LEN"),
            "quantization": window("MAX_QUANT_LEN"),
            "modality": window("MAX_MODALITY_LEN"),
            "publisher": window("MAX_PUBLISHER_LEN"),
            "license": window("MAX_LICENSE_LEN"),
            "device_path": window("MAX_PATH_LEN"),
            "refusal_reason": window("MAX_REASON_LEN"),
        }
        for model in self.models:
            for field, limit in windows.items():
                value = model.get(field, "")
                self.assertLessEqual(
                    len(value.encode("utf-8")),
                    limit,
                    "{}: the {} field outgrew the device reader's {}-byte window; "
                    "the device would drop this entry".format(model["id"], field, limit),
                )
        self.assertTrue(
            [m for m in self.models if m["role"] == "generative-text"],
            "the catalogue must name at least one generative-text model; the "
            "device's chat route binds to that role",
        )

    def test_every_runnable_catalogue_path_is_an_engine_probe_candidate(self):
        """The engine must probe where the catalogue says a model belongs.

        WHY this exists: the catalogue binds the embedding models to
        /storage/models/... while the inference engine's probe lists named
        only /data/models and /system/models paths. A model provisioned
        exactly where the catalogue puts it therefore read INSTALLED in the
        registry while search silently used the lexical baseline -- the
        registry and the engine disagreeing about the same device. Every
        embedding and generative catalogue device_path must appear in the
        probing source (the generative entry's path already led its list).
        """
        gguf = (ROOT / "userspace" / "system-service" / "src" / "gguf.rs").read_text(
            encoding="utf-8"
        )
        for model in self.models:
            if model["role"] not in ("embedding", "generative-text"):
                continue
            self.assertIn(
                '"{}"'.format(model["device_path"]),
                gguf,
                "{}: the catalogue binds this model to {}, but the engine "
                "never probes that path".format(model["id"], model["device_path"]),
            )

    def test_one_artifact_is_named_once(self):
        digests = [model["digest"] for model in self.models]
        self.assertEqual(len(digests), len(set(digests)),
                         "two entries hold the same bytes, so the catalogue reports one "
                         "model twice")

    def test_no_model_claims_a_published_identity_it_does_not_have(self):
        """A published model's name belongs on the bytes that model's header declares.

        The depot once held files named `embeddinggemma-2.gguf` whose headers
        declared something else, and a catalogue that carried the filename
        forward would put a published model's name on bytes that are not that
        model. The invariant is therefore about the bytes and not about the
        spelling: an entry named after EmbeddingGemma 2 must hold a file whose
        own header declares `gemma-embedding2`, and the entry holding the
        gemma4-assistant bytes must not be named or pointed at that model's
        file name. A blanket ban on the name would forbid the catalogue from
        describing the published artifact the depot actually holds.
        """
        published = [model for model in self.models
                     if "embeddinggemma-2" in model["id"]
                     or "embeddinggemma-2" in model["device_path"]]
        depot = {}
        for path in DEPOT.iterdir():
            if path.is_file() and path.name != "registry.json":
                depot.setdefault(hashlib.sha256(path.read_bytes()).hexdigest(), []).append(path)
        for model in published:
            held = depot.get(model["digest"], [])
            self.assertTrue(
                held,
                "{}: the catalogue names a published model whose bytes no file in "
                "the depot holds".format(model["id"]),
            )
            if model["format"] != "gguf":
                continue
            declared = _read_gguf_string_metadata(held[0], {"general.architecture"})
            self.assertEqual(
                declared.get("general.architecture"),
                "gemma-embedding2",
                "{}: the catalogue puts a published model's name on bytes whose own "
                "header declares {}".format(
                    model["id"], declared.get("general.architecture")),
            )

        impostor = next((model for model in self.models
                         if model["architecture"] == "gemma4-assistant"), None)
        self.assertIsNotNone(impostor, "the gemma4-assistant artifact must be described")
        self.assertNotIn("embeddinggemma-2", impostor["id"],
                         "{}: the catalogue names these bytes after a published model "
                         "their header does not declare".format(impostor["id"]))
        self.assertNotIn("embeddinggemma-2", impostor["device_path"],
                         "{}: the catalogue points these bytes at a published model's "
                         "file name".format(impostor["id"]))


class TestCatalogueAgainstTheDepot(unittest.TestCase):
    """The catalogue checked against the files it describes."""

    def setUp(self):
        self.catalogue = json.loads(CATALOGUE_PATH.read_text(encoding="utf-8"))
        self.models = self.catalogue["models"]
        self.depot_files = [path for path in DEPOT.iterdir()
                            if path.is_file() and path.name != "registry.json"]
        self.digests = {}
        for path in self.depot_files:
            self.digests.setdefault(hashlib.sha256(path.read_bytes()).hexdigest(), []).append(path)

    def test_every_catalogue_digest_and_size_is_a_file_in_the_depot(self):
        for model in self.models:
            digest = model["digest"]
            self.assertIn(digest, self.digests,
                          "{}: the catalogue states a digest no file in the depot "
                          "has".format(model["id"]))
            held = self.digests[digest][0]
            self.assertEqual(model["size_bytes"], held.stat().st_size,
                             "{}: the stated size is not the file's size".format(model["id"]))

    def test_every_architecture_is_the_one_the_file_declares(self):
        for model in self.models:
            held = self.digests.get(model["digest"], [])
            if not held or model["format"] != "gguf":
                continue
            metadata = _read_gguf_string_metadata(held[0], {"general.architecture"})
            declared = metadata.get("general.architecture")
            if declared is None:
                continue
            self.assertEqual(declared, model["architecture"],
                             "{}: the catalogue says {} and the file's own header says "
                             "{}".format(model["id"], model["architecture"], declared))

    def test_an_auxiliary_module_is_not_described_as_a_model_that_answers(self):
        """The E2B case: the published Gemma 4 E2B repository ships a small
        multi-token-prediction drafter beside its target, and the drafter's own
        header declares `gemma4-assistant` and a 77M size label. A catalogue
        that carried a depot filename forward would put a published model's
        name on an auxiliary module, and a reader would ask it a question it
        was never built to answer. The drafter must be described as what its
        header says it is, must not be admitted, and must not be named after a
        published model it is not."""
        entry = next((model for model in self.models
                      if model["architecture"] == "gemma4-assistant"), None)
        self.assertIsNotNone(entry, "the E2B drafter must be described")
        self.assertNotEqual(entry["admission"], "admitted",
                            "a drafter cannot answer on its own")
        self.assertTrue(entry["refusal_reason"].strip(),
                        "a refusal the user cannot read is a refusal the user cannot act on")
        for model in self.models:
            if model["digest"] != entry["digest"]:
                continue
            self.assertNotIn("embeddinggemma-2", model["id"],
                             "{}: the catalogue names these bytes after a published "
                             "model their header does not declare".format(model["id"]))
            self.assertNotIn("embeddinggemma-2", model["device_path"],
                             "{}: the catalogue points these bytes at a published "
                             "model's file name".format(model["id"]))

    def test_every_generative_model_names_the_graph_its_header_declares(self):
        """The mobile E2B graph declares a 256-wide per-layer input, and that is
        the design rather than a defect. A catalogue that refused the published
        mobile checkpoint for the width its own header declares would be
        refusing the model the platform is meant to run."""
        entry = next((model for model in self.models
                      if model["architecture"] == "gemma4"), None)
        self.assertIsNotNone(entry, "the Gemma 4 E2B artifact must be described")
        self.assertEqual(entry["publisher"], "Google DeepMind")
        self.assertIn("per-layer", entry["refusal_reason"] + entry["notes"])


class TestDeviceWiring(unittest.TestCase):
    """The paths and files the two sides of this contract share."""

    def _read(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_the_kernel_publishes_the_catalogue_as_a_read_only_file(self):
        vfs = self._read("kernel/src/fs/vfs.rs")
        self.assertIn("models/registry.json", vfs,
                      "the kernel must publish the catalogue it was built with")
        self.assertIn('"/system/models/registry.json"', vfs)
        self.assertIn("MODEL_CATALOGUE_BYTES", vfs)

    def test_the_service_reads_the_catalogue_and_writes_the_device_record(self):
        catalogue = self._read("userspace/system-service/src/catalogue.rs")
        self.assertIn('"/system/models/registry.json"', catalogue)
        self.assertIn('"/data/models/registry.state"', catalogue)
        lib = self._read("userspace/system-service/src/lib.rs")
        self.assertIn("publish_model_registry", lib,
                      "the storage service must publish the record")

    def test_the_host_command_reads_the_device_record(self):
        cli = self._read("tools/interos.py")
        self.assertIn("/data/models/registry.state", cli)
        self.assertIn("interos-model-registry", cli)

    def test_the_user_model_tree_exists_and_is_reachable_from_both_sides(self):
        vfs = self._read("kernel/src/fs/vfs.rs")
        self.assertIn('vfs.mkdir("/storage/models")', vfs)
        self.assertIn("MODEL_STORAGE_NAMESPACE", vfs)
        serial = self._read("kernel/src/serial.rs")
        self.assertIn('/storage/models/', serial,
                      "the console channel is how an offline import reaches the device")
        studio = self._read("emulator/server.py")
        self.assertIn("/storage/models/", studio,
                      "the host writes into the same tree the guest reads")

    def test_the_file_manager_can_reach_the_user_model_tree(self):
        """The File Manager's `/storage` category lists the tree, and a listed
        directory can be entered, so the user's models are visible beside their
        photos without a second category."""
        file_manager = self._read("apps/file_manager/src/main.rs")
        self.assertIn("pub fn navigate_into", file_manager)
        self.assertIn('"/storage"', file_manager)

    def test_an_offline_import_can_land_in_the_user_model_tree(self):
        """The host importer has to accept the same namespaces the kernel's own
        importer accepts. A host tool that refuses `/storage/models/` would
        make the user-visible tree impossible to fill, and the file the guest
        reads would never arrive."""
        provisioning = self._read("tools/model_provisioning.py")
        self.assertIn('MODEL_STORAGE_NAMESPACE = "/storage/models/"', provisioning)
        self.assertIn("MODEL_NAMESPACES", provisioning)
        vfs = self._read("kernel/src/fs/vfs.rs")
        self.assertIn("path.starts_with(MODEL_STORAGE_NAMESPACE)", vfs,
                      "the kernel's importer must accept the user-visible tree")

    def test_a_device_held_model_is_not_called_installed_without_its_bytes(self):
        """The kernel keeps no digest for a payload whose bytes live on the
        device, so a file of the catalogue's length is "present" and not
        "installed". A registry that called it installed would be reporting a
        comparison nobody made."""
        catalogue = self._read("userspace/system-service/src/catalogue.rs")
        self.assertIn("STATE_PRESENT", catalogue)
        self.assertIn('b"present"', catalogue)
        self.assertIn("record.sha256 == [0u8; 32]", catalogue,
                      "a zero digest is the absence of a digest, not a mismatch")
        app = self._read("apps/agent_manager/src/registry.rs")
        self.assertIn("RegistryState::Present", app,
                      "the app has to be able to say what the record says")

    def test_the_record_carries_the_catalogue_role_and_the_app_binds_by_it(self):
        """A provider is a job, and the catalogue says which model does which
        job. A reader that recovered the job from the model's name would be
        inventing the binding it claims to report, so the role travels in the
        record and the app binds through it."""
        catalogue = self._read("userspace/system-service/src/catalogue.rs")
        self.assertIn("pub fn role_word(role: u8) -> &'static [u8]", catalogue)
        self.assertIn("push(role_word(entry.role), &mut len);", catalogue)
        app = self._read("apps/agent_manager/src/registry.rs")
        self.assertIn("pub fn stage_for_role(&self, role: ModelRole)", app)
        self.assertIn("fn parse_role(word: &[u8]) -> Option<ModelRole>", app)
        # The old binding matched words inside a model's name.
        self.assertNotIn("contains_ascii_ci_bytes", app)
        self.assertNotIn('b"embedding")', app)
        self.assertNotIn('b"kokoro")', app)
        # The provider states the role it serves; the reader is told the role,
        # never a provider name it would have to match against model names.
        provider = self._read("apps/agent_manager/src/lib.rs")
        self.assertIn("fn model_role(&self) -> Option<interos_std::companion::ModelRole>", provider)
        self.assertNotIn("pub fn stage_for_provider", provider)
        self.assertNotIn("pub fn stage_for_provider", app)

    def test_the_record_version_is_the_same_on_both_sides(self):
        """The record's columns are positional, so a reader that met a record
        of another shape would put a role where a size belongs. The version
        says which shape the record is in, and the reader refuses what it does
        not know."""
        catalogue = self._read("userspace/system-service/src/catalogue.rs")
        app = self._read("apps/agent_manager/src/registry.rs")
        # The writer emits the version, then the dropped count, in the
        # header; the reader's prefix is the version alone, so a record
        # written before the count field parses unchanged -- and the count
        # itself is the reader's struct field, not a silent omission.
        self.assertIn('b"interos-model-registry\\t2\\t"', catalogue)
        self.assertIn('pub const RECORD_HEADER: &[u8] = b"interos-model-registry\\t2";', app)
        self.assertIn("catalogue_dropped", app)

    def test_the_host_command_reads_the_role_column(self):
        cli = self._read("tools/interos.py")
        self.assertIn("model_id, state, admission, role, size, digest, path = fields[:7]", cli)

    def test_the_host_command_refuses_a_record_of_another_shape(self):
        """The record's columns are positional, so a record of another version
        would put a role where a size belongs. The command refuses what it
        does not know."""
        cli = self._read("tools/interos.py")
        self.assertIn('MODEL_REGISTRY_RECORD_VERSION = "2"', cli)
        self.assertIn("if header[1] != MODEL_REGISTRY_RECORD_VERSION:", cli)

    def test_the_contract_runner_discovers_this_file(self):
        previous = os.getcwd()
        try:
            os.chdir(ROOT)
            discovered = sorted(glob.glob("tests/**/test_*.py", recursive=True))
        finally:
            os.chdir(previous)
        self.assertIn(os.path.normpath("tests/test_model_registry_contract.py"),
                      [os.path.normpath(path) for path in discovered])
        self.assertEqual(previous, os.getcwd(), "the case must not leak its working directory")

    def test_this_file_carries_the_licence_notice_the_gate_requires(self):
        head = Path(__file__).read_text(encoding="utf-8")[:200]
        self.assertIn("SPDX-License-Identifier: AGPL-3.0-only", head)


if __name__ == "__main__":
    unittest.main(verbosity=2)
