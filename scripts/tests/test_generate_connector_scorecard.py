"""The connector scorecard credits each test to the connector it tests.

The trap is a shared test file: `test_saas_connectors.py` covers many
connectors, and crediting every test in it to every connector it imports
would hand a paging test to connectors that have none. These cases build a
small tree and check the attribution, the CODEOWNERS rule order, and that
the committed page is current.
"""

from __future__ import annotations

import importlib.util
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


card = _load("generate_connector_scorecard")


def _tree(tmp_path: Path, monkeypatch) -> None:
    connectors = tmp_path / "connectors"
    connectors.mkdir()
    (connectors / "alpha.py").write_text('class AlphaConnector(Base):\n    connector_name = "Alpha"\n')
    (connectors / "beta.py").write_text('class BetaConnector(Base):\n    connector_name = "Beta"\n')
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_alpha.py").write_text(
        "from app.connectors.alpha import AlphaConnector\n\ndef test_reads():\n    pass\n\ndef test_follows_cursor():\n    pass\n"
    )
    (tests / "test_shared.py").write_text(
        "from app.connectors.alpha import AlphaConnector\nfrom app.connectors.beta import BetaConnector\n\n"
        "def test_alpha_pagination():\n    AlphaConnector()\n\n"
        "def test_beta_normalizes():\n    BetaConnector()\n\n"
        "def test_every_connector_has_a_name():\n    pass\n"
    )
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "beta.md").write_text("# Beta\n")
    owners = tmp_path / "CODEOWNERS"
    owners.write_text("* @everyone\n/services/connectors/app/connectors/beta.py @beta-team\n")
    sample = _load("generate_sample_index")
    monkeypatch.setattr(card, "CONNECTORS", connectors)
    monkeypatch.setattr(card, "TESTS", tests)
    monkeypatch.setattr(card, "DOCS", docs)
    monkeypatch.setattr(card, "CODEOWNERS", owners)
    monkeypatch.setattr(sample, "CONNECTORS", connectors)
    monkeypatch.setattr(sample, "FIXTURES", tmp_path / "fixtures")
    monkeypatch.setattr(card, "_sample_index", lambda: sample)


def test_a_shared_file_credits_each_test_to_the_connector_it_names(tmp_path, monkeypatch) -> None:
    _tree(tmp_path, monkeypatch)
    rows = {r.module: r for r in card.rows()}
    # alpha: two in its own file, its paging test and the unnamed one in the shared file.
    assert rows["alpha"].tests == 4
    assert rows["alpha"].paging
    # beta: its own test and the unnamed one; alpha's paging test is not beta's.
    assert rows["beta"].tests == 2
    assert not rows["beta"].paging


def test_owner_is_the_last_matching_codeowners_rule(tmp_path, monkeypatch) -> None:
    _tree(tmp_path, monkeypatch)
    rows = {r.module: r for r in card.rows()}
    assert rows["alpha"].owner == "@everyone"
    assert rows["beta"].owner == "@beta-team"
    assert rows["beta"].docs and not rows["alpha"].docs


def test_the_page_lists_every_registered_connector() -> None:
    registered = _load("generate_connector_count").parse_registry_count()
    assert len(card.rows()) == registered


def test_committed_page_is_current() -> None:
    assert card.main(["--check"]) == 0
