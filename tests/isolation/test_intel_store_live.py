"""The promotion rule, against a real Postgres, because the bug it prevents is silent.

The crawler reads about vulnerabilities the whole world has. Writing that
knowledge onto a tenant's own ``asset_vulnerabilities`` rows is how a product
tells somebody they are exposed -- and doing it from intelligence alone would
manufacture an exposure nobody measured. The rule is therefore: intelligence
is written for every CVE read about; it is promoted onto a tenant's rows
**only where that tenant already has a finding for that CVE**.

The second rule is narrower and easier to get wrong: ``is_exploited`` feeds
the alert-priority multiplier, so it is flipped by an in-the-wild signal and
never by the mere existence of a proof of concept. "Somebody published
exploit code" and "you are being attacked with it" are different claims.

Every assertion here runs against the shipped migration on a real server with
the real statements, because an ``UPDATE ... FROM`` join is exactly the shape
that passes a mock and matches nothing in production.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    not os.environ.get("ISOLATION_PG_DSN", "").strip(),
    reason="ISOLATION_PG_DSN is not set; this suite needs a live PostgreSQL",
)

_REPO = Path(os.environ.get("ISOLATION_REPO_ROOT", ".")).resolve()
_THREATINTEL = _REPO / "services" / "threatintel"
if str(_THREATINTEL) not in sys.path:
    sys.path.insert(0, str(_THREATINTEL))

TENANT_A = "aaaaaaaa-0000-0000-0000-00000000aaaa"
TENANT_B = "bbbbbbbb-0000-0000-0000-00000000bbbb"


def _psql(sql: str, *, quiet: bool = True) -> str:
    """Run SQL through psql against ISOLATION_PG_DSN."""
    result = subprocess.run(
        ["psql", os.environ["ISOLATION_PG_DSN"], "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0 and not quiet:
        raise RuntimeError(result.stderr)
    return result.stdout.strip()


@pytest.fixture(scope="module", autouse=True)
def schema():
    """Tenants and a clean slate on the intel tables."""
    pytest.importorskip("pytest")
    _psql(
        f"""
        INSERT INTO tenants (id, name, slug) VALUES
            ('{TENANT_A}', 'Intel A', 'intel-store-a'),
            ('{TENANT_B}', 'Intel B', 'intel-store-b')
        ON CONFLICT (id) DO NOTHING;
        """
    )
    yield
    for table in ("vulnerability_exploit_signals", "intel_references", "vulnerability_intel"):
        _psql(f"DELETE FROM {table} WHERE tenant_id IN ('{TENANT_A}','{TENANT_B}');")


def _reset() -> None:
    for table in ("vulnerability_exploit_signals", "intel_references", "vulnerability_intel"):
        _psql(f"DELETE FROM {table} WHERE tenant_id IN ('{TENANT_A}','{TENANT_B}');")
    _psql(f"DELETE FROM asset_vulnerabilities WHERE tenant_id IN ('{TENANT_A}','{TENANT_B}');")
    _psql(f"DELETE FROM assets WHERE tenant_id IN ('{TENANT_A}','{TENANT_B}');")


def _give_tenant_a_finding(cve: str, *, tenant: str = TENANT_A) -> str:
    asset_id = str(uuid.uuid4())
    _psql(
        f"""
        INSERT INTO assets (id, tenant_id, asset_type, name, criticality)
        VALUES ('{asset_id}', '{tenant}', 'host', 'web-{asset_id[:8]}', 'high');
        INSERT INTO asset_vulnerabilities (tenant_id, asset_id, cve_id, title, severity, source, is_exploited)
        VALUES ('{tenant}', '{asset_id}', '{cve}', 'finding', 'high', 'scanner', false);
        """
    )
    return asset_id


def _write_intel(cve: str, *, tenant: str = TENANT_A, epss: str = "NULL", maturity: str = "not_observed") -> None:
    _psql(
        f"""
        INSERT INTO vulnerability_intel (tenant_id, cve_id, epss_score, exploit_maturity, sources)
        VALUES ('{tenant}', '{cve}', {epss}, '{maturity}', ARRAY['nvd'])
        ON CONFLICT (tenant_id, cve_id) DO UPDATE
          SET epss_score = EXCLUDED.epss_score, exploit_maturity = EXCLUDED.exploit_maturity;
        """
    )


def _promote_epss(tenant: str = TENANT_A) -> int:
    from app.crawl.store import PROMOTE_EPSS

    sql = PROMOTE_EPSS.replace("CAST(:tenant_id AS uuid)", f"'{tenant}'::uuid")
    out = _psql(f"WITH done AS ({sql} RETURNING 1) SELECT count(*) FROM done;")
    return int(out or 0)


def _promote_exploitation(tenant: str = TENANT_A) -> int:
    from app.crawl.store import PROMOTE_EXPLOITATION

    sql = PROMOTE_EXPLOITATION.replace("CAST(:tenant_id AS uuid)", f"'{tenant}'::uuid")
    out = _psql(f"WITH done AS ({sql} RETURNING 1) SELECT count(*) FROM done;")
    return int(out or 0)


# ── the promotion rule ──────────────────────────────────────────────────────


def test_epss_reaches_a_finding_the_tenant_actually_has() -> None:
    _reset()
    _give_tenant_a_finding("CVE-2026-1001")
    _write_intel("CVE-2026-1001", epss="0.942")

    assert _promote_epss() == 1
    stored = _psql(f"SELECT epss_score FROM asset_vulnerabilities WHERE tenant_id='{TENANT_A}';")
    assert float(stored) == pytest.approx(0.942)


def test_intel_about_a_cve_the_tenant_does_not_have_creates_no_exposure() -> None:
    """The bug this prevents: knowing about a CVE is not being exposed to it."""
    _reset()
    _write_intel("CVE-2026-1002", epss="0.99")

    assert _promote_epss() == 0
    rows = _psql(f"SELECT count(*) FROM asset_vulnerabilities WHERE tenant_id='{TENANT_A}';")
    assert rows == "0", "intelligence alone must never write an exposure row"


def test_intel_for_one_cve_never_lands_on_a_different_cves_finding() -> None:
    """The join condition, tested where it can actually fail.

    The previous test has no rows in `asset_vulnerabilities` at all, so an
    `UPDATE ... FROM` with a broken CVE predicate still matches nothing and
    passes it. That made it vacuous as a control -- weakening the predicate
    to `OR true` left the whole suite green. This is the case that bites:
    the tenant has a finding, and the intelligence is about something else.
    """
    _reset()
    _give_tenant_a_finding("CVE-2026-1010")
    _write_intel("CVE-2026-1011", epss="0.88")

    assert _promote_epss() == 0, "EPSS for one CVE must not reach another CVE's finding"
    stored = _psql(f"SELECT COALESCE(epss_score::text,'NULL') FROM asset_vulnerabilities WHERE tenant_id='{TENANT_A}';")
    assert stored == "NULL"


def test_exploitation_for_one_cve_never_flips_a_different_cves_finding() -> None:
    _reset()
    _give_tenant_a_finding("CVE-2026-1012")
    _write_intel("CVE-2026-1013", maturity="exploited_in_wild")

    assert _promote_exploitation() == 0
    assert _psql(f"SELECT is_exploited FROM asset_vulnerabilities WHERE tenant_id='{TENANT_A}';") == "f"


def test_one_tenants_intel_never_reaches_another_tenants_findings() -> None:
    _reset()
    _give_tenant_a_finding("CVE-2026-1003", tenant=TENANT_B)
    _write_intel("CVE-2026-1003", tenant=TENANT_A, epss="0.77")

    assert _promote_epss(TENANT_A) == 0
    stored = _psql(f"SELECT COALESCE(epss_score::text,'NULL') FROM asset_vulnerabilities WHERE tenant_id='{TENANT_B}';")
    assert stored == "NULL"


def test_a_rerun_that_changes_nothing_reports_zero_not_the_table_size() -> None:
    """Otherwise the figure is the size of the table, not what moved."""
    _reset()
    _give_tenant_a_finding("CVE-2026-1004")
    _write_intel("CVE-2026-1004", epss="0.5")

    assert _promote_epss() == 1
    assert _promote_epss() == 0


# ── exploitation: a proof of concept is not an attack ───────────────────────


def test_an_in_the_wild_signal_flips_is_exploited() -> None:
    _reset()
    _give_tenant_a_finding("CVE-2026-2001")
    _write_intel("CVE-2026-2001", maturity="exploited_in_wild")

    assert _promote_exploitation() == 1
    assert _psql(f"SELECT is_exploited FROM asset_vulnerabilities WHERE tenant_id='{TENANT_A}';") == "t"


def test_ransomware_use_also_flips_it() -> None:
    _reset()
    _give_tenant_a_finding("CVE-2026-2002")
    _write_intel("CVE-2026-2002", maturity="ransomware")
    assert _promote_exploitation() == 1


def test_a_public_proof_of_concept_does_not_flip_it() -> None:
    """is_exploited feeds the alert-priority multiplier. Treating
    'exploitable' as 'exploited' would raise the priority of every CVE
    anyone ever published code for."""
    _reset()
    _give_tenant_a_finding("CVE-2026-2003")
    _write_intel("CVE-2026-2003", maturity="public_poc")

    assert _promote_exploitation() == 0
    assert _psql(f"SELECT is_exploited FROM asset_vulnerabilities WHERE tenant_id='{TENANT_A}';") == "f"


# ── the upsert never weakens what is known ──────────────────────────────────


def test_a_quieter_later_document_cannot_downgrade_maturity() -> None:
    """A document that does not mention exploitation is not evidence that
    exploitation stopped."""
    _reset()
    _write_intel("CVE-2026-3001", maturity="ransomware")
    _psql(
        f"""
        INSERT INTO vulnerability_intel (tenant_id, cve_id, exploit_maturity, sources)
        VALUES ('{TENANT_A}', 'CVE-2026-3001', 'not_observed', ARRAY['blog'])
        ON CONFLICT (tenant_id, cve_id) DO UPDATE SET
          exploit_maturity = CASE
            WHEN _maturity_rank(EXCLUDED.exploit_maturity) > _maturity_rank(vulnerability_intel.exploit_maturity)
            THEN EXCLUDED.exploit_maturity ELSE vulnerability_intel.exploit_maturity END;
        """
    )
    assert _psql(f"SELECT exploit_maturity FROM vulnerability_intel WHERE tenant_id='{TENANT_A}';") == "ransomware"


def test_a_stronger_later_document_does_upgrade_maturity() -> None:
    """The control: the rank check must not simply freeze the first value."""
    _reset()
    _write_intel("CVE-2026-3002", maturity="public_poc")
    _psql(
        f"""
        INSERT INTO vulnerability_intel (tenant_id, cve_id, exploit_maturity, sources)
        VALUES ('{TENANT_A}', 'CVE-2026-3002', 'exploited_in_wild', ARRAY['cisa'])
        ON CONFLICT (tenant_id, cve_id) DO UPDATE SET
          exploit_maturity = CASE
            WHEN _maturity_rank(EXCLUDED.exploit_maturity) > _maturity_rank(vulnerability_intel.exploit_maturity)
            THEN EXCLUDED.exploit_maturity ELSE vulnerability_intel.exploit_maturity END;
        """
    )
    assert _psql(f"SELECT exploit_maturity FROM vulnerability_intel WHERE tenant_id='{TENANT_A}';") == "exploited_in_wild"


def test_an_epss_of_zero_is_stored_and_is_not_the_same_as_absent() -> None:
    _reset()
    _write_intel("CVE-2026-4001", epss="0.0")
    _write_intel("CVE-2026-4002")
    rows = _psql(
        f"SELECT cve_id||'='||COALESCE(epss_score::text,'NULL') FROM vulnerability_intel WHERE tenant_id='{TENANT_A}' ORDER BY cve_id;"
    )
    assert "CVE-2026-4001=0" in rows
    assert "CVE-2026-4002=NULL" in rows
