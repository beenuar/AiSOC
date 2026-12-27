"""The offline bundle carries images and a model across an air gap, verified (#2592).

The first group builds bundles by hand and runs ``verify``: every altered or
missing artifact must be named. The second runs the real tool against a real
Docker daemon: build a bundle from an image and a model volume, delete the
image, load it back from the bundle alone, and check the image ID and the
model's files are the ones that were built. It runs where
``AISOC_OFFLINE_DOCKER_TESTS=1`` says a daemon is available, which the offline
profile's CI job sets.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import tarfile
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("offline_bundle", REPO / "scripts" / "offline_bundle.py")
assert _spec and _spec.loader
ob = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ob)

MODEL = "llama3.2:3b-instruct-q4_K_M"


def _models_tar(blobs: dict[str, bytes], *, listed: list[str] | None = None) -> tuple[bytes, bytes]:
    """A tar of ``models/`` as Ollama lays it out, and the model manifest inside it."""
    digests = {hashlib.sha256(content).hexdigest(): content for content in blobs.values()}
    names = listed if listed is not None else list(digests)
    manifest = json.dumps(
        {"schemaVersion": 2, "config": {"digest": f"sha256:{names[0]}"}, "layers": [{"digest": f"sha256:{n}"} for n in names[1:]]}
    ).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:

        def add(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

        add(ob.ollama_manifest_path(MODEL), manifest)
        for digest, content in digests.items():
            add(f"models/blobs/sha256-{digest}", content)
    return buffer.getvalue(), manifest


def _bundle(tmp_path: Path, models_tar: bytes, manifest_bytes: bytes) -> Path:
    bundle = tmp_path / "bundle"
    (bundle / "images").mkdir(parents=True)
    (bundle / "models").mkdir()
    image = bundle / "images" / "api.tar"
    image.write_bytes(b"pretend image archive")
    (bundle / ob.MODELS_ARCHIVE).write_bytes(models_tar)
    (bundle / "manifest.json").write_text(
        json.dumps(
            {
                "format": ob.FORMAT,
                "images": [{"ref": "aisoc/api:1", "id": "sha256:abc", "archive": "images/api.tar", "sha256": ob.sha256_file(image)}],
                "models": [
                    {
                        "name": MODEL,
                        "manifest": ob.ollama_manifest_path(MODEL),
                        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                        "archive": ob.MODELS_ARCHIVE,
                        "archive_sha256": hashlib.sha256(models_tar).hexdigest(),
                    }
                ],
            }
        )
    )
    return bundle


def test_a_whole_bundle_verifies(tmp_path: Path) -> None:
    models_tar, manifest = _models_tar({"config": b"{}", "weights": b"w" * 4096})
    assert ob.verify(_bundle(tmp_path, models_tar, manifest)) == []


def test_an_altered_image_archive_is_named(tmp_path: Path) -> None:
    models_tar, manifest = _models_tar({"config": b"{}", "weights": b"w" * 4096})
    bundle = _bundle(tmp_path, models_tar, manifest)
    (bundle / "images" / "api.tar").write_bytes(b"something else")

    assert ob.verify(bundle) == ["image aisoc/api:1: images/api.tar does not match its recorded SHA-256"]


def test_a_missing_image_archive_is_named(tmp_path: Path) -> None:
    models_tar, manifest = _models_tar({"config": b"{}", "weights": b"w" * 4096})
    bundle = _bundle(tmp_path, models_tar, manifest)
    (bundle / "images" / "api.tar").unlink()

    assert ob.verify(bundle) == ["image aisoc/api:1: images/api.tar is missing"]


def test_a_blob_the_model_lists_but_the_bundle_lacks_is_named(tmp_path: Path) -> None:
    absent = hashlib.sha256(b"never packed").hexdigest()
    present = hashlib.sha256(b"{}").hexdigest()
    models_tar, manifest = _models_tar({"config": b"{}"}, listed=[present, absent])

    problems = ob.verify(_bundle(tmp_path, models_tar, manifest))

    assert problems == [f"model {MODEL}: blob sha256:{absent} is missing"]


def test_a_blob_that_does_not_hash_to_its_name_is_named(tmp_path: Path) -> None:
    forged = hashlib.sha256(b"the real weights").hexdigest()
    buffer = io.BytesIO()
    manifest = json.dumps({"config": {"digest": f"sha256:{forged}"}, "layers": []}).encode()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in ((ob.ollama_manifest_path(MODEL), manifest), (f"models/blobs/sha256-{forged}", b"tampered weights")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

    problems = ob.verify(_bundle(tmp_path, buffer.getvalue(), manifest))

    assert problems == [f"model {MODEL}: blob sha256:{forged} does not hash to its name"]


def test_load_refuses_a_bundle_that_does_not_verify_and_loads_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    models_tar, manifest = _models_tar({"config": b"{}", "weights": b"w" * 4096})
    bundle = _bundle(tmp_path, models_tar, manifest)
    (bundle / "images" / "api.tar").write_bytes(b"something else")
    calls: list[tuple[str, ...]] = []

    def record(*args: str, **_: object) -> bytes:
        calls.append(args)
        return b""

    monkeypatch.setattr(ob, "_docker", record)

    with pytest.raises(ob.BundleError, match="nothing was loaded"):
        ob.load(bundle, "vol", tmp_path / "out.json", None)

    assert calls == [], "the tool called docker for a bundle that did not verify"
    assert not (tmp_path / "out.json").exists()


_DOCKER = os.environ.get("AISOC_OFFLINE_DOCKER_TESTS") == "1"


@pytest.mark.skipif(not _DOCKER, reason="needs a Docker daemon; AISOC_OFFLINE_DOCKER_TESTS=1 enables it")
def test_a_bundle_round_trips_through_a_real_docker_daemon(tmp_path: Path) -> None:
    image = os.environ["AISOC_OFFLINE_TEST_IMAGE"]
    suffix = uuid.uuid4().hex[:8]
    tag = f"aisoc-offline-roundtrip:{suffix}"
    source_volume, target_volume = f"aisoc-offline-src-{suffix}", f"aisoc-offline-dst-{suffix}"
    subprocess.run(["docker", "tag", image, tag], check=True)
    image_id = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", tag], check=True, capture_output=True, text=True
    ).stdout.strip()
    models_tar, _ = _models_tar({"config": b'{"model_format":"gguf"}', "weights": os.urandom(256 * 1024)})
    try:
        # The model as `ollama pull` would have left it in a volume.
        subprocess.run(["docker", "volume", "create", source_volume], check=True, capture_output=True)
        staged = tmp_path / "staged.tar"
        staged.write_bytes(models_tar)
        ob._tar_to_volume(staged, source_volume, tag)

        out = tmp_path / "bundle"
        ob.build(out, [tag], MODEL, source_volume, tag)
        assert ob.verify(out) == []

        # The offline host has neither the image nor the model.
        subprocess.run(["docker", "image", "rm", tag], check=True, capture_output=True)
        manifest_out = tmp_path / "offline" / "manifest.json"
        ob.load(out, target_volume, manifest_out, None)

        loaded = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", tag], check=True, capture_output=True, text=True
        ).stdout.strip()
        assert loaded == image_id
        restored = tmp_path / "restored.tar"
        ob._volume_to_tar(target_volume, tag, restored)
        with tarfile.open(restored) as got, tarfile.open(fileobj=io.BytesIO(models_tar)) as want:
            got_files = {m.name: got.extractfile(m).read() for m in got.getmembers() if m.isfile()}  # type: ignore[union-attr]
            want_files = {m.name: want.extractfile(m).read() for m in want.getmembers() if m.isfile()}  # type: ignore[union-attr]
        assert got_files == want_files
        assert json.loads(manifest_out.read_text())["images"][0]["id"] == image_id
    finally:
        subprocess.run(["docker", "image", "rm", "-f", tag], capture_output=True)
        subprocess.run(["docker", "volume", "rm", "-f", source_volume, target_volume], capture_output=True)
