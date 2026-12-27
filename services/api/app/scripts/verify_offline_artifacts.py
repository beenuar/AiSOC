"""Refuse to start the offline profile on artifacts that cannot be verified.

Runs as the ``offline-verify`` one-shot service in
``infra/compose/docker-compose.offline.yml``; the services that need the local
model depend on it completing successfully, so a missing or altered artifact
stops the stack at startup with a list of what is wrong instead of a triage
path that quietly falls back or, worse, reaches for a download.

What it checks, against the manifest ``scripts/offline_bundle.py`` wrote when
the bundle was built on a connected machine:

* every model the bundle carries, and the one this deployment is configured to
  use (``AISOC_LLM_LOCAL_MODEL``), is present;
* the model's Ollama manifest has the SHA-256 recorded in the bundle, so the
  file that lists the model's blobs is the one that was built;
* every blob that manifest lists exists, has the listed size and hashes to the
  digest it is named by.

Images are verified by ``offline_bundle.py load`` before ``docker load``, and
the overlay sets ``pull_policy: never``, so an image that is not there is a
startup error rather than a pull. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

MANIFEST_VAR = "AISOC_OFFLINE_MANIFEST"
MODEL_ROOT_VAR = "AISOC_OFFLINE_MODEL_ROOT"
MODEL_VAR = "AISOC_LLM_LOCAL_MODEL"
FORMAT = "aisoc-offline/1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ollama_manifest_path(name: str) -> str:
    """Where Ollama keeps the manifest for ``name`` (``model:tag``, library namespace)."""
    model, _, tag = name.partition(":")
    namespace, _, short = model.rpartition("/")
    return f"models/manifests/registry.ollama.ai/{namespace or 'library'}/{short}/{tag or 'latest'}"


def verify(manifest_path: Path, model_root: Path, required_model: str | None) -> list[str]:
    """Every problem found; empty means verified."""
    if not manifest_path.is_file():
        return [f"no offline manifest at {manifest_path}: load a bundle with `python3 scripts/offline_bundle.py load <bundle>`"]
    try:
        manifest: dict[str, Any] = json.loads(manifest_path.read_text())
    except (OSError, ValueError) as exc:
        return [f"the offline manifest at {manifest_path} is unreadable: {exc}"]
    if manifest.get("format") != FORMAT:
        return [f"the offline manifest is format {manifest.get('format')!r}, expected {FORMAT!r}"]

    problems: list[str] = []
    entries = [m for m in manifest.get("models") or [] if isinstance(m, dict)]
    models = {m["name"]: m for m in entries if isinstance(m.get("name"), str) and m["name"]}
    if len(models) != len(entries):
        problems.append(f"the offline manifest has {len(entries) - len(models)} model entry(ies) with no name, which cannot be checked")
    if required_model and required_model not in models:
        problems.append(
            f"this deployment uses model {required_model!r}, and the bundle does not carry it (it carries {sorted(models) or 'none'})"
        )

    for name, entry in models.items():
        relative = entry.get("manifest") or ollama_manifest_path(str(name))
        path = model_root / relative
        if not path.is_file():
            problems.append(f"model {name}: its manifest {relative} is missing")
            continue
        actual = sha256_file(path)
        if actual != entry.get("manifest_sha256"):
            problems.append(f"model {name}: manifest {relative} hashes to {actual}, the bundle recorded {entry.get('manifest_sha256')}")
            continue
        try:
            listed = json.loads(path.read_text())
        except ValueError as exc:
            problems.append(f"model {name}: manifest {relative} is not JSON: {exc}")
            continue
        blobs = [listed.get("config") or {}, *(listed.get("layers") or [])]
        for blob in blobs:
            digest = str(blob.get("digest") or "")
            if not digest.startswith("sha256:"):
                problems.append(f"model {name}: a blob has no sha256 digest")
                continue
            hex_digest = digest.split(":", 1)[1]
            blob_path = model_root / "models" / "blobs" / f"sha256-{hex_digest}"
            if not blob_path.is_file():
                problems.append(f"model {name}: blob {digest} is missing")
                continue
            size = blob.get("size")
            if isinstance(size, int) and blob_path.stat().st_size != size:
                problems.append(f"model {name}: blob {digest} is {blob_path.stat().st_size} bytes, the manifest lists {size}")
                continue
            if sha256_file(blob_path) != hex_digest:
                problems.append(f"model {name}: blob {digest} does not hash to its name")
    return problems


def main() -> int:
    manifest_path = Path(os.getenv(MANIFEST_VAR, "/offline/manifest.json"))
    model_root = Path(os.getenv(MODEL_ROOT_VAR, "/ollama"))
    required = (os.getenv(MODEL_VAR) or "").strip() or None
    problems = verify(manifest_path, model_root, required)
    if problems:
        print("aisoc offline: the stack will not start on artifacts that cannot be verified.", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        print("Rebuild the bundle on a connected machine and load it again; see apps/docs/docs/operations/air-gapped.md.", file=sys.stderr)
        return 1
    print(f"aisoc offline: every artifact in {manifest_path} verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
