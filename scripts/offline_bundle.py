#!/usr/bin/env python3
"""Build, verify and load an offline bundle for the AiSOC offline profile.

An air-gapped host cannot pull an image or a model, so everything the stack
runs is carried in on a bundle built on a connected machine:

    # connected machine, with the stack's images present and the model pulled
    python3 scripts/offline_bundle.py build --out aisoc-offline \\
        --model-volume aisoc_ollama_data --model llama3.2:3b-instruct-q4_K_M

    # offline host, after copying the directory across
    python3 scripts/offline_bundle.py load aisoc-offline

``build`` saves every image the offline profile runs (``docker save``) and the
model's files (out of the Ollama volume, through ``docker cp`` from a container
that is created and never started), and writes ``manifest.json`` with the
SHA-256 of every archive, each image's ID, and the SHA-256 of the model's
Ollama manifest.

``verify`` checks every archive against the manifest, and every model blob
against the digest it is named by, and lists each problem. ``load`` verifies
first and loads nothing if anything fails; it then loads the images, confirms
each one has the recorded ID, restores the model into the offline profile's
volume and writes the manifest to ``offline/manifest.json``, where the
profile's start-up check reads it.

Needs only the Docker CLI and the standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested  # noqa: E402

self_test_if_requested(__file__)

REPO = repo_root()
FORMAT = "aisoc-offline/1"
OFFLINE_MODEL_VOLUME = "aisoc-offline-ollama"
MODELS_ARCHIVE = "models/ollama-models.tar"
DEFAULT_MANIFEST_OUT = REPO / "offline" / "manifest.json"
COMPOSE_FILES = ("docker-compose.yml", "infra/compose/docker-compose.offline.yml")


class BundleError(RuntimeError):
    pass


def _docker(*args: str, stdin: bytes | None = None) -> bytes:
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True, check=False)  # noqa: S603, S607 - the operator's own docker CLI
    if result.returncode != 0:
        raise BundleError(f"docker {' '.join(args[:2])} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ollama_manifest_path(name: str) -> str:
    """Mirrors ``services/api/app/scripts/verify_offline_artifacts.py``."""
    model, _, tag = name.partition(":")
    namespace, _, short = model.rpartition("/")
    return f"models/manifests/registry.ollama.ai/{namespace or 'library'}/{short}/{tag or 'latest'}"


def compose_images() -> list[str]:
    """The images the offline profile runs, as compose resolves them."""
    files = [arg for f in COMPOSE_FILES for arg in ("-f", str(REPO / f))]
    out = subprocess.run(["docker", "compose", *files, "config", "--images"], capture_output=True, check=False, cwd=REPO)  # noqa: S603, S607
    if out.returncode != 0:
        raise BundleError(f"docker compose config failed: {out.stderr.decode(errors='replace').strip()}")
    return sorted({line.strip() for line in out.stdout.decode().splitlines() if line.strip()})


def _safe(ref: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", ref)


#: The copy containers are created and never started, so their command only has
#: to satisfy ``docker create`` for an image that declares none.
_NEVER_RUN = "/aisoc-offline-copy-container-never-runs"


def _volume_to_tar(volume: str, helper_image: str, destination: Path) -> None:
    """Copy ``/models`` out of ``volume`` as a tar, using a container that never runs."""
    container = _docker("create", "-v", f"{volume}:/ollama:ro", helper_image, _NEVER_RUN).decode().strip()
    try:
        destination.write_bytes(_docker("cp", f"{container}:/ollama/models", "-"))
    finally:
        _docker("rm", "-f", container)


def _tar_to_volume(archive: Path, volume: str, helper_image: str) -> None:
    container = _docker("create", "-v", f"{volume}:/ollama", helper_image, _NEVER_RUN).decode().strip()
    try:
        _docker("cp", "-", f"{container}:/ollama", stdin=archive.read_bytes())
    finally:
        _docker("rm", "-f", container)


def _read_member(archive: Path, name: str) -> bytes | None:
    with tarfile.open(archive) as tar:
        try:
            member = tar.getmember(name)
        except KeyError:
            return None
        handle = tar.extractfile(member)
        return handle.read() if handle else None


def build(out: Path, images: list[str], model: str | None, model_volume: str | None, helper_image: str | None) -> dict[str, Any]:
    if out.exists() and any(out.iterdir()):
        raise BundleError(f"{out} is not empty; build into a new directory")
    (out / "images").mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"format": FORMAT, "created_at": datetime.now(UTC).isoformat(), "images": [], "models": []}
    for ref in images:
        try:
            image_id = _docker("image", "inspect", "--format", "{{.Id}}", ref).decode().strip()
        except BundleError as exc:
            raise BundleError(f"image {ref} is not on this machine; pull or build it first ({exc})") from exc
        archive = out / "images" / f"{_safe(ref)}.tar"
        _docker("save", "-o", str(archive), ref)
        manifest["images"].append({"ref": ref, "id": image_id, "archive": str(archive.relative_to(out)), "sha256": sha256_file(archive)})
    if model:
        if not model_volume:
            raise BundleError("--model needs --model-volume, the Docker volume the model was pulled into")
        archive = out / MODELS_ARCHIVE
        archive.parent.mkdir(parents=True, exist_ok=True)
        _volume_to_tar(model_volume, helper_image or images[0], archive)
        manifest_member = ollama_manifest_path(model)
        content = _read_member(archive, manifest_member)
        if content is None:
            raise BundleError(f"model {model} is not in volume {model_volume}: no {manifest_member}")
        manifest["models"].append(
            {
                "name": model,
                "manifest": manifest_member,
                "manifest_sha256": hashlib.sha256(content).hexdigest(),
                "archive": MODELS_ARCHIVE,
                "archive_sha256": sha256_file(archive),
            }
        )
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def verify(bundle: Path) -> list[str]:
    """Every problem with ``bundle``; empty means it verified."""
    manifest_path = bundle / "manifest.json"
    if not manifest_path.is_file():
        return [f"{bundle} has no manifest.json"]
    try:
        manifest = json.loads(manifest_path.read_text())
    except ValueError as exc:
        return [f"manifest.json is not JSON: {exc}"]
    if manifest.get("format") != FORMAT:
        return [f"manifest.json is format {manifest.get('format')!r}, expected {FORMAT!r}"]
    problems: list[str] = []
    for image in manifest.get("images") or []:
        path = bundle / image["archive"]
        if not path.is_file():
            problems.append(f"image {image['ref']}: {image['archive']} is missing")
        elif sha256_file(path) != image["sha256"]:
            problems.append(f"image {image['ref']}: {image['archive']} does not match its recorded SHA-256")
    for model in manifest.get("models") or []:
        path = bundle / model["archive"]
        if not path.is_file():
            problems.append(f"model {model['name']}: {model['archive']} is missing")
            continue
        if sha256_file(path) != model["archive_sha256"]:
            problems.append(f"model {model['name']}: {model['archive']} does not match its recorded SHA-256")
            continue
        content = _read_member(path, model["manifest"])
        if content is None or hashlib.sha256(content).hexdigest() != model["manifest_sha256"]:
            problems.append(f"model {model['name']}: its Ollama manifest is missing or altered")
            continue
        listed = json.loads(content)
        wanted = {str(b.get("digest", "")).split(":", 1)[-1] for b in [listed.get("config") or {}, *(listed.get("layers") or [])]}
        with tarfile.open(path) as tar:
            present = {}
            for member in tar.getmembers():
                if member.isfile() and "/blobs/sha256-" in f"/{member.name}":
                    handle = tar.extractfile(member)
                    if handle is None:
                        continue
                    digest = hashlib.sha256()
                    with handle:
                        while chunk := handle.read(1024 * 1024):
                            digest.update(chunk)
                    present[member.name.rsplit("sha256-", 1)[1]] = digest.hexdigest()
        for hex_digest in sorted(wanted):
            if hex_digest not in present:
                problems.append(f"model {model['name']}: blob sha256:{hex_digest} is missing")
            elif present[hex_digest] != hex_digest:
                problems.append(f"model {model['name']}: blob sha256:{hex_digest} does not hash to its name")
    return problems


def load(bundle: Path, model_volume: str, manifest_out: Path, helper_image: str | None) -> None:
    problems = verify(bundle)
    if problems:
        raise BundleError("the bundle did not verify; nothing was loaded:\n" + "\n".join(f"  - {p}" for p in problems))
    manifest = json.loads((bundle / "manifest.json").read_text())
    for image in manifest["images"]:
        _docker("load", "-i", str(bundle / image["archive"]))
        loaded = _docker("image", "inspect", "--format", "{{.Id}}", image["ref"]).decode().strip()
        if loaded != image["id"]:
            raise BundleError(f"image {image['ref']} loaded as {loaded}, the bundle recorded {image['id']}")
    for model in manifest.get("models") or []:
        _docker("volume", "create", model_volume)
        helper = helper_image or (manifest["images"][0]["ref"] if manifest["images"] else None)
        if helper is None:
            raise BundleError("restoring a model needs an image to create a container from; pass --helper-image")
        _tar_to_volume(bundle / model["archive"], model_volume, helper)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(bundle / "manifest.json", manifest_out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--image", action="append", default=[], help="an image to carry; default: every image the offline profile runs")
    b.add_argument("--model", help="the Ollama model to carry, e.g. llama3.2:3b-instruct-q4_K_M")
    b.add_argument("--model-volume", help="the Docker volume the model was pulled into")
    b.add_argument("--helper-image", help="an image to create the copy container from (default: the first image)")
    v = sub.add_parser("verify")
    v.add_argument("bundle", type=Path)
    ld = sub.add_parser("load")
    ld.add_argument("bundle", type=Path)
    ld.add_argument("--model-volume", default=OFFLINE_MODEL_VOLUME)
    ld.add_argument("--manifest-out", type=Path, default=DEFAULT_MANIFEST_OUT)
    ld.add_argument("--helper-image")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build(args.out, args.image or compose_images(), args.model, args.model_volume, args.helper_image)
            print(f"offline bundle: {len(manifest['images'])} image(s), {len(manifest['models'])} model(s) in {args.out}")
        elif args.command == "verify":
            problems = verify(args.bundle)
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
            print("offline bundle: verified" if not problems else f"offline bundle: {len(problems)} problem(s)")
            return 1 if problems else 0
        else:
            load(args.bundle, args.model_volume, args.manifest_out, args.helper_image)
            print(f"offline bundle: verified and loaded; start-up check reads {args.manifest_out}")
    except BundleError as exc:
        print(f"offline bundle: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
