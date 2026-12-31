"""The sample event index lists every registered connector exactly once,
links only files that exist, and CI fails when it is stale."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


index = _load("generate_sample_index")


def test_every_registered_connector_appears_once():
    page = index.render(index.connectors(), index.samples())
    modules = re.findall(r"^\| [^|]+ \| `([a-z0-9_]+)` \|", page, flags=re.MULTILINE)
    assert sorted(modules) == sorted(index.connectors())
    registered = _load("generate_connector_count").parse_registry_count()
    assert len(modules) == registered


def test_links_point_at_files_on_disk():
    page = index.render(index.connectors(), index.samples())
    links = re.findall(re.escape(index.BLOB) + r"([^)]+)\)", page)
    assert links
    for rel in links:
        assert (REPO / rel).is_file(), rel


def test_a_fixture_directory_belongs_to_its_longest_matching_module():
    modules = {"aws_cloudtrail": "CloudTrail", "aws_cloudtrail_s3": "CloudTrail S3", "okta": "Okta"}
    assert index._owner("aws_cloudtrail_s3", modules) == "aws_cloudtrail_s3"
    assert index._owner("okta_extra", modules) == "okta"
    assert index._owner("aws_cloudtrail_s3_extra", modules) == "aws_cloudtrail_s3"
    assert index._owner("nothing", modules) is None


def test_new_sample_moves_a_connector_out_of_the_needs_list(tmp_path):
    connectors = tmp_path / "connectors"
    connectors.mkdir()
    (connectors / "acme.py").write_text('class A:\n    connector_name = "Acme"\n')
    fixtures = tmp_path / "fixtures"
    before = index.render(index.connectors(connectors), index.samples(fixtures))
    assert before.split("## Connectors that need a sample")[1].count("`acme`") == 1
    (fixtures / "acme").mkdir(parents=True)
    sample = fixtures / "acme" / "sample_event.json"
    sample.write_text("{}")
    monkey_root = index.ROOT
    try:
        index.ROOT = tmp_path
        after = index.render(index.connectors(connectors), index.samples(fixtures))
    finally:
        index.ROOT = monkey_root
    assert after.split("## Connectors that need a sample")[0].count("`acme`") == 1
    assert "1 of 1 connectors have one" in after


def test_committed_page_is_current():
    assert index.main(["--check"]) == 0
