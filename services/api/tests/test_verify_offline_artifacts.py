"""The offline profile refuses to start on artifacts it cannot verify (#2592).

Runs the real verifier over real files laid out the way Ollama stores a model:
a manifest under ``models/manifests/...`` listing blobs named by their own
SHA-256 under ``models/blobs``. Each failure must name what is wrong.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from app.scripts import verify_offline_artifacts as v

MODEL = "llama3.2:3b-instruct-q4_K_M"


def _stage(root: Path) -> Path:
    """A model as Ollama stores it, and a bundle manifest for it. Returns the manifest path."""
    blobs = root / "models" / "blobs"
    blobs.mkdir(parents=True)
    listed = []
    for content in (b'{"model_format":"gguf"}', b"weights" * 1000):
        digest = hashlib.sha256(content).hexdigest()
        (blobs / f"sha256-{digest}").write_bytes(content)
        listed.append({"digest": f"sha256:{digest}", "size": len(content)})
    manifest_rel = v.ollama_manifest_path(MODEL)
    ollama_manifest = root / manifest_rel
    ollama_manifest.parent.mkdir(parents=True)
    ollama_manifest.write_text(json.dumps({"schemaVersion": 2, "config": listed[0], "layers": listed[1:]}))
    bundle = root / "manifest.json"
    bundle.write_text(
        json.dumps(
            {
                "format": v.FORMAT,
                "images": [],
                "models": [{"name": MODEL, "manifest": manifest_rel, "manifest_sha256": v.sha256_file(ollama_manifest)}],
            }
        )
    )
    return bundle


def test_a_complete_bundle_verifies(tmp_path: Path) -> None:
    assert v.verify(_stage(tmp_path), tmp_path, MODEL) == []


def test_a_missing_manifest_says_how_to_load_one(tmp_path: Path) -> None:
    problems = v.verify(tmp_path / "manifest.json", tmp_path, MODEL)
    assert len(problems) == 1 and "offline_bundle.py load" in problems[0]


def test_a_missing_blob_is_named(tmp_path: Path) -> None:
    bundle = _stage(tmp_path)
    victim = sorted((tmp_path / "models" / "blobs").iterdir())[0]
    victim.unlink()

    problems = v.verify(bundle, tmp_path, MODEL)

    assert any(victim.name.replace("sha256-", "sha256:") in p and "missing" in p for p in problems), problems


def test_an_altered_blob_is_refused(tmp_path: Path) -> None:
    bundle = _stage(tmp_path)
    largest = max((tmp_path / "models" / "blobs").iterdir(), key=lambda p: p.stat().st_size)
    data = bytearray(largest.read_bytes())
    data[0] ^= 1
    largest.write_bytes(bytes(data))

    problems = v.verify(bundle, tmp_path, MODEL)

    assert any("does not hash to its name" in p for p in problems), problems


def test_a_substituted_model_manifest_is_refused(tmp_path: Path) -> None:
    """Swapping the list of blobs is caught by the hash the bundle recorded for it."""
    bundle = _stage(tmp_path)
    path = tmp_path / v.ollama_manifest_path(MODEL)
    path.write_text(path.read_text() + " ")

    problems = v.verify(bundle, tmp_path, MODEL)

    assert any("the bundle recorded" in p for p in problems), problems


def test_a_configured_model_the_bundle_does_not_carry_is_refused(tmp_path: Path) -> None:
    problems = v.verify(_stage(tmp_path), tmp_path, "qwen2.5:7b")
    assert any("'qwen2.5:7b'" in p and "does not carry" in p for p in problems), problems


def test_every_problem_is_reported_at_once(tmp_path: Path) -> None:
    bundle = _stage(tmp_path)
    for blob in (tmp_path / "models" / "blobs").iterdir():
        blob.unlink()

    assert len(v.verify(bundle, tmp_path, MODEL)) == 2


def test_a_model_entry_with_no_name_is_reported_not_skipped(tmp_path: Path) -> None:
    """An unnamed entry cannot be checked; reading past it would let an unverified model through."""
    bundle = _stage(tmp_path)
    data = json.loads(bundle.read_text())
    data["models"].append({"manifest": data["models"][0]["manifest"], "manifest_sha256": "0" * 64})
    bundle.write_text(json.dumps(data))
    problems = v.verify(bundle, tmp_path, MODEL)
    assert any("with no name" in p for p in problems), problems
