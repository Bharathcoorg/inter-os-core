#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Fetch or verify the published GGUF weights the model suites measure.

WHY THIS EXISTS. The model acceptance suites measure the real published
artifacts -- their headers, metadata windows and descriptor tables -- and they
refuse to substitute a smaller fixture. Those artifacts are external test
inputs, not repository artifacts, so they are fetched here, at a pinned
revision, and checked against the publisher's own byte count and SHA-256
before any suite is allowed to read them.

WHAT IT DOES NOT DO. It never writes a file at a path a suite reads unless the
downloaded bytes match the pinned digest exactly, and it never synthesises a
stand-in when a download fails: a failed download leaves the suite blocked,
which is the truthful state.

USAGE
    python tools/download_model_weights.py            # fetch every artifact
    python tools/download_model_weights.py --verify-only
    python tools/download_model_weights.py --only embeddinggemma2
"""

import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(ROOT, "target", "verify", "models")

# Each artifact is pinned by repository, revision, file name, byte count and
# publisher SHA-256. The revision is the commit the file was measured against,
# so a later re-upload cannot silently change the bytes a suite measures.
ARTIFACTS = (
    {
        "id": "embeddinggemma300m",
        "repo_id": "ggml-org/embeddinggemma-300M-GGUF",
        "revision": "0f741b5a6585bd53aeb15cd1372c56f2a0f65e12",
        "filename": "embeddinggemma-300M-Q8_0.gguf",
        "bytes": 333_590_944,
        "sha256": "b5ce9d77a3fc4b3b39ccb5643c36777911cc4eb46a66962eadfa3f5f60490d63",
        "architecture": "gemma-embedding",
        "quantization": "Q8_0",
        "license": "Google Gemma terms of use",
        "role": "embedding",
    },
    {
        "id": "embeddinggemma2",
        "repo_id": "unsloth/embeddinggemma-2-GGUF",
        "revision": "031f0d4b35536f69ab3509d4893c923264fcf253",
        "filename": "embeddinggemma-2-UD-Q4_K_XL.gguf",
        "bytes": 175_673_856,
        "sha256": "ea905fd08e8061db77a0031cbb5096d459d7cfd2bdd0ad2ba66e483f16719493",
        "architecture": "embeddinggemma2",
        "quantization": "Q4_K_XL (unsloth dynamic)",
        "license": "Google Gemma terms of use",
        "role": "embedding",
    },
    {
        "id": "gemma4e2bq2",
        "repo_id": "unsloth/gemma-4-E2B-it-qat-GGUF",
        "revision": "66a399f68ddd113b06dff02fca9523e55465d11d",
        "filename": "gemma-4-E2B-it-qat-UD-Q2_K_XL.gguf",
        "bytes": 2_186_186_784,
        "sha256": "0a5bbc20f91f92da96ab4870fa71b356c45b8500a7b8b9c3e0eb48359b72da28",
        "architecture": "gemma4",
        "quantization": "Q2_K_XL (unsloth dynamic)",
        "license": "Google Gemma terms of use",
        "role": "generation",
    },
)


def log(message):
    print(message, flush=True)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def artifact_path(artifact):
    return os.path.join(MODEL_DIR, artifact["filename"])


def verify_artifact(artifact):
    """Return (ok, detail) for a file already on disk."""
    path = artifact_path(artifact)
    if not os.path.isfile(path):
        return False, f"absent at {path}"
    size = os.path.getsize(path)
    if size != artifact["bytes"]:
        return False, f"{size} bytes on disk, publisher declares {artifact['bytes']}"
    digest = sha256_file(path)
    if digest != artifact["sha256"]:
        return False, f"SHA-256 {digest}, publisher declares {artifact['sha256']}"
    return True, f"{size} bytes, SHA-256 {digest}"


def write_provenance(artifact):
    """Record the source, digest and identity beside the artifact, not in the repository."""
    path = artifact_path(artifact)
    record = {
        "filename": artifact["filename"],
        "source_repo": artifact["repo_id"],
        "source_revision": artifact["revision"],
        "source_url": f"https://huggingface.co/{artifact['repo_id']}/blob/{artifact['revision']}/{artifact['filename']}",
        "bytes": artifact["bytes"],
        "sha256": artifact["sha256"],
        "architecture": artifact["architecture"],
        "quantization": artifact["quantization"],
        "license": artifact["license"],
        "role": artifact["role"],
    }
    provenance_path = path + ".provenance.json"
    with open(provenance_path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return provenance_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only", action="store_true",
                        help="check the local artifacts against the pinned digests")
    parser.add_argument("--only", action="append", default=None,
                        help="fetch or verify only the named artifact id")
    args = parser.parse_args()

    selected = [item for item in ARTIFACTS if not args.only or item["id"] in args.only]
    if args.only and not selected:
        parser.exit(1, "No artifact matches --only; known ids: "
                       + ", ".join(item["id"] for item in ARTIFACTS) + "\n")

    os.makedirs(MODEL_DIR, exist_ok=True)

    if args.verify_only:
        failures = 0
        for artifact in selected:
            ok, detail = verify_artifact(artifact)
            if ok:
                log(f"Verified {artifact['filename']} ({detail})")
            else:
                failures += 1
                log(f"UNVERIFIED {artifact['filename']}: {detail}")
        return 1 if failures else 0

    from huggingface_hub import hf_hub_download

    for artifact in selected:
        log(f"\n=== {artifact['filename']} <- {artifact['repo_id']}@{artifact['revision']}")
        ok, detail = verify_artifact(artifact)
        if ok:
            log(f"  already present and verified ({detail})")
            write_provenance(artifact)
            continue
        path = hf_hub_download(
            repo_id=artifact["repo_id"],
            filename=artifact["filename"],
            revision=artifact["revision"],
            local_dir=MODEL_DIR,
            force_download=False,
        )
        downloaded = os.path.join(MODEL_DIR, artifact["filename"])
        if os.path.abspath(path) != os.path.abspath(downloaded):
            os.replace(path, downloaded)
        size = os.path.getsize(downloaded)
        if size != artifact["bytes"]:
            log(f"  ERROR: downloaded {size} bytes, publisher declares {artifact['bytes']}")
            return 1
        digest = sha256_file(downloaded)
        if digest != artifact["sha256"]:
            log(f"  ERROR: SHA-256 {digest}, publisher declares {artifact['sha256']}")
            return 1
        provenance = write_provenance(artifact)
        log(f"  verified {size} bytes, SHA-256 {digest}")
        log(f"  provenance: {os.path.relpath(provenance, ROOT)}")

    log("\n[SUCCESS] every selected artifact is present and matches the publisher digest.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
