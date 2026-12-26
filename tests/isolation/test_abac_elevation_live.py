"""ABAC conditions, time-boxed elevation and workload identities, live.

Depth plan item 8.2. Migration ``087_enterprise_iam.sql`` created three
tables — ``permission_conditions``, ``privilege_grants`` and
``workload_identities`` — and shipped **no reader for any of them**. The
repository said so itself: ``CHANGELOG.md`` records "nothing reads any of
them", and ``FIX_PASS_PROGRESS.md`` retracted the claim. ``app/security/abac.py``
is a complete, tested evaluator whose only importer was
``role_grants.narrow_by_conditions``, which had no caller either.

A table with no reader cannot be distinguished from a working control by any
offline suite, because the offline suite mocks the database the reader would
have queried. So this drives the real application against real Postgres with
every migration applied, mints real JWTs, and asks the question at the only
layer that answers it: what status code does the route return?

Production posture, deliberately
--------------------------------
``ENVIRONMENT=production``. ``development`` is in ``AUTH_BYPASS_ENVIRONMENTS``,
so an uncredentialed request there resolves to a demo **admin** — inside the
one suite whose purpose is proving that authorization narrows, that would make
every assertion pass for the wrong reason.

Both directions, every time
---------------------------
An authorization control is only proven by its refusal, so each capability is
asserted in both directions:

* a condition that does not match **denies**, and the same request with no
  condition configured **succeeds** — otherwise a route that 403s on
  everything would satisfy the first assertion;
* an elevation grant **allows** a permission the role lacks, and the same
  grant **expired** or **revoked** denies it again;
* a workload credential **authenticates** and a revoked one does not.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio

pytestmark = [
    pytest.mark.asyncio(loop_scope="module"),
    pytest.mark.skipif(
        not os.environ.get("ISOLATION_IAM_DSN", "").strip(),
        reason="ISOLATION_IAM_DSN is not set; this suite needs a live Postgres",
    ),
]

#: The test client's peer address under ``httpx.ASGITransport``. Conditions
#: are written to match or miss it deliberately rather than by luck.
CLIENT_IP = "127.0.0.1"
MATCHING_CIDR = "127.0.0.0/8"
MISSING_CIDR = "10.0.0.0/8"

SIGNING_SECRET = "ci-access-governance-signing-secret-at-least-32-chars"


def _dsn() -> str:
    """What the **application** connects as: the DML-only runtime role.

    Not the schema owner. A superuser ignores every row-level-security policy
    even under `FORCE ROW LEVEL SECURITY`, so a suite about authorization run
    as one proves less than it appears to —
    `scripts/check_runtime_db_role.py` holds that line across every
    deployment surface and caught this job's first draft doing it.
    """
    value = os.environ.get("ISOLATION_IAM_DSN", "").strip()
    if not value:
        pytest.skip("ISOLATION_IAM_DSN is not set")
    return value


def _admin_dsn() -> str:
    """What the **fixtures** connect as, standing in for a migration.

    `privilege_grants` and `permission_conditions` carry
    `WITH CHECK (tenant_id = current_tenant_id())`, so an INSERT as the
    runtime role with no tenant context set is refused — correctly. Seeding
    is an owner's act, which is why it gets its own credential rather than
    the suite relaxing the policy it is here to exercise.

    Falls back to the application DSN so a single-role local database still
    works; CI sets both.
    """
    return os.environ.get("ISOLATION_IAM_ADMIN_DSN", "").strip() or _dsn()


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_client():
    """The real application, in production posture, against real Postgres."""
    pytest.importorskip("httpx")
    os.environ["DATABASE_URL"] = _dsn()
    os.environ["ENVIRONMENT"] = "production"
    os.environ["SECRET_KEY"] = SIGNING_SECRET
    # No trusted proxies, so `resolve_client_ip` returns the direct peer and
    # an X-Forwarded-For header cannot move a principal into a permitted
    # range. That property gets its own assertion below.
    os.environ.pop("AISOC_TRUSTED_PROXIES", None)

    import httpx
    from app.main import create_application

    application = create_application()
    transport = httpx.ASGITransport(app=application, client=(CLIENT_IP, 51234))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def pool():
    asyncpg = pytest.importorskip("asyncpg")
    created = await asyncpg.create_pool(_admin_dsn().replace("postgresql+asyncpg://", "postgresql://"), min_size=1, max_size=4)
    yield created
    await created.close()


@pytest.fixture(autouse=True)
def _clean_permission_cache():
    """A resolved set cached from a previous test would answer the next one.

    The cache is keyed on an RBAC version counter the production grant paths
    bump; these tests write rows with SQL, so they clear it by hand.
    """
    from app.core.permission_cache import reset_for_tests

    reset_for_tests()
    yield
    reset_for_tests()


async def _tenant_with_user(pool, *, role: str) -> tuple[str, str]:
    """A tenant and one active user holding ``role``, by raw SQL.

    No RBAC rows, so `resolve_permissions` takes its documented bootstrap
    path and the static map answers — which is the configuration almost every
    deployment is in, and therefore the one an attribute condition has to
    narrow.
    """
    tenant_id, user_id = str(uuid.uuid4()), str(uuid.uuid4())
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, $2, $3)",
            tenant_id,
            "iam-depth-82",
            f"iam82-{tenant_id[:8]}",
        )
        await conn.execute(
            """
            INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active)
            VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, TRUE)
            """,
            user_id,
            tenant_id,
            f"u-{user_id[:8]}@iam82.test",
            f"u-{user_id[:8]}",
            "x" * 60,
            role,
        )
    return tenant_id, user_id


def _token(user_id: str, tenant_id: str) -> str:
    """A real access token, signed with the key the server verifies against."""
    from app.core.security import create_access_token

    return create_access_token({"sub": user_id, "tenant_id": tenant_id})


def _auth(user_id: str, tenant_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_token(user_id, tenant_id)}"}


async def _condition(pool, tenant_id: str, *, permission: str, operator: str, value) -> None:  # noqa: ANN001
    import json

    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO permission_conditions (tenant_id, permission, condition, description, enabled)
            VALUES ($1::uuid, $2, $3::jsonb, $4, TRUE)
            """,
            tenant_id,
            permission,
            json.dumps({"operator": operator, "value": value}),
            f"{operator} on {permission}",
        )


async def _grant(
    pool,
    tenant_id: str,
    user_id: str,
    *,
    permissions: list[str],
    expires_in: timedelta = timedelta(minutes=30),
    revoked: bool = False,
    approved: bool = True,
) -> str:
    """One elevation row. ``approved`` defaults on; the off case is a test.

    A row with ``approved_by_id IS NULL`` is a *request*, not a grant, and
    must confer nothing — otherwise approval is a record rather than a gate.
    """
    approver = None
    if approved:
        _, approver = await _tenant_with_user(pool, role="tenant_admin")
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO privilege_grants
                (tenant_id, user_id, permissions, justification, approved_by_id, expires_at, revoked_at)
            VALUES ($1::uuid, $2::uuid, $3::text[], $4, $5::uuid, $6, $7)
            RETURNING id
            """,
            tenant_id,
            user_id,
            permissions,
            "isolation suite",
            approver,
            datetime.now(UTC) + expires_in,
            datetime.now(UTC) if revoked else None,
        )
    return str(row["id"])


def _case_body() -> dict:
    return {"title": f"iam-82 {uuid.uuid4().hex[:8]}", "severity": "low"}


class TestAnAttributeConditionNarrowsThePermission:
    """`permission_conditions` had no reader, so every row in it was inert."""

    async def test_a_condition_that_does_not_match_denies(self, app_client, pool) -> None:  # noqa: ANN001
        """The reproduce case.

        A `tenant_admin` holds `cases:write` statically. A condition
        restricting that permission to a CIDR the caller is not in must refuse
        the request. Against the pre-fix tree the row is never read and the
        case is created — a 201 where the operator configured a denial.
        """
        tenant_id, user_id = await _tenant_with_user(pool, role="tenant_admin")
        await _condition(pool, tenant_id, permission="cases:write", operator="ip_in_cidr", value=MISSING_CIDR)

        resp = await app_client.post("/api/v1/cases", headers=_auth(user_id, tenant_id), json=_case_body())

        assert resp.status_code == 403, (
            f"a permission_conditions row restricting cases:write to {MISSING_CIDR} did not refuse a "
            f"caller from {CLIENT_IP}; got {resp.status_code}. The table has no reader."
        )

    async def test_with_no_condition_configured_the_same_request_succeeds(self, app_client, pool) -> None:  # noqa: ANN001
        """The negative control for the assertion above.

        Without this, a route that refused everything would satisfy it.
        """
        tenant_id, user_id = await _tenant_with_user(pool, role="tenant_admin")

        resp = await app_client.post("/api/v1/cases", headers=_auth(user_id, tenant_id), json=_case_body())

        assert resp.status_code == 201, f"an unconditioned cases:write was refused ({resp.status_code}): {resp.text[:300]}"

    async def test_a_condition_that_matches_allows(self, app_client, pool) -> None:  # noqa: ANN001
        """Conditions narrow; a satisfied one must not itself become a denial."""
        tenant_id, user_id = await _tenant_with_user(pool, role="tenant_admin")
        await _condition(pool, tenant_id, permission="cases:write", operator="ip_in_cidr", value=MATCHING_CIDR)

        resp = await app_client.post("/api/v1/cases", headers=_auth(user_id, tenant_id), json=_case_body())

        assert resp.status_code == 201, f"a satisfied condition refused the request ({resp.status_code}): {resp.text[:300]}"

    async def test_a_condition_on_another_permission_does_not_leak(self, app_client, pool) -> None:  # noqa: ANN001
        """A condition is scoped to the permission it names.

        An evaluator that applied every row to every check would make one
        narrow rule a tenant-wide outage.
        """
        tenant_id, user_id = await _tenant_with_user(pool, role="tenant_admin")
        await _condition(pool, tenant_id, permission="rules:write", operator="ip_in_cidr", value=MISSING_CIDR)

        resp = await app_client.post("/api/v1/cases", headers=_auth(user_id, tenant_id), json=_case_body())

        assert resp.status_code == 201, f"a condition on rules:write refused cases:write ({resp.status_code})"

    async def test_a_forwarded_header_cannot_move_the_caller_into_the_permitted_range(self, app_client, pool) -> None:  # noqa: ANN001
        """The attribute must not be one the caller can set.

        With no trusted proxies configured, `X-Forwarded-For` is ignored, so a
        caller cannot satisfy an address condition by claiming an address.
        """
        tenant_id, user_id = await _tenant_with_user(pool, role="tenant_admin")
        await _condition(pool, tenant_id, permission="cases:write", operator="ip_in_cidr", value=MISSING_CIDR)

        headers = {**_auth(user_id, tenant_id), "X-Forwarded-For": "10.1.2.3"}
        resp = await app_client.post("/api/v1/cases", headers=headers, json=_case_body())

        assert resp.status_code == 403, f"a caller satisfied an address condition by sending X-Forwarded-For; got {resp.status_code}"

    async def test_a_disabled_condition_is_not_applied(self, app_client, pool) -> None:  # noqa: ANN001
        """`enabled = FALSE` is how an operator turns a rule off without deleting it."""
        tenant_id, user_id = await _tenant_with_user(pool, role="tenant_admin")
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO permission_conditions (tenant_id, permission, condition, enabled)
                VALUES ($1::uuid, 'cases:write', '{"operator": "ip_in_cidr", "value": "10.0.0.0/8"}'::jsonb, FALSE)
                """,
                tenant_id,
            )

        resp = await app_client.post("/api/v1/cases", headers=_auth(user_id, tenant_id), json=_case_body())

        assert resp.status_code == 201, f"a disabled condition was still enforced ({resp.status_code})"

    async def test_another_tenants_condition_does_not_apply(self, app_client, pool) -> None:  # noqa: ANN001
        """Conditions are tenant-scoped, and a reader that forgot the predicate
        would let one tenant's policy refuse another tenant's work."""
        victim_tenant, victim_user = await _tenant_with_user(pool, role="tenant_admin")
        other_tenant, _ = await _tenant_with_user(pool, role="tenant_admin")
        await _condition(pool, other_tenant, permission="cases:write", operator="ip_in_cidr", value=MISSING_CIDR)

        resp = await app_client.post("/api/v1/cases", headers=_auth(victim_user, victim_tenant), json=_case_body())

        assert resp.status_code == 201, f"another tenant's condition refused this tenant's request ({resp.status_code})"


class TestElevationIsTimeBoxed:
    """`privilege_grants` had no reader, so an approved elevation did nothing."""

    async def test_a_live_grant_confers_a_permission_the_role_lacks(self, app_client, pool) -> None:  # noqa: ANN001
        """The reproduce case. A viewer does not hold `roles:read`."""
        from app.core.security import ROLE_PERMISSIONS

        assert "roles:read" not in ROLE_PERMISSIONS["viewer"]

        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        await _grant(pool, tenant_id, user_id, permissions=["roles:read"])

        resp = await app_client.get("/api/v1/rbac/roles", headers=_auth(user_id, tenant_id))

        assert resp.status_code == 200, (
            f"a live privilege_grants row conferring roles:read did not take effect; got {resp.status_code}. The table has no reader."
        )

    async def test_without_a_grant_the_same_call_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        """The negative control: the viewer really does lack the permission."""
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")

        resp = await app_client.get("/api/v1/rbac/roles", headers=_auth(user_id, tenant_id))

        assert resp.status_code == 403, f"a viewer read the roles screen with no elevation ({resp.status_code})"

    async def test_an_expired_grant_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        """Automatic expiry, checked at use.

        A sweep job that revokes grants is a job that can be down, and a grant
        outliving its window because a worker crashed is the failure mode JIT
        elevation exists to remove.
        """
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        await _grant(pool, tenant_id, user_id, permissions=["roles:read"], expires_in=timedelta(minutes=-1))

        resp = await app_client.get("/api/v1/rbac/roles", headers=_auth(user_id, tenant_id))

        assert resp.status_code == 403, f"an expired elevation still conferred roles:read ({resp.status_code})"

    async def test_a_revoked_grant_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        await _grant(pool, tenant_id, user_id, permissions=["roles:read"], revoked=True)

        resp = await app_client.get("/api/v1/rbac/roles", headers=_auth(user_id, tenant_id))

        assert resp.status_code == 403, f"a revoked elevation still conferred roles:read ({resp.status_code})"

    async def test_an_unapproved_request_confers_nothing(self, app_client, pool) -> None:  # noqa: ANN001
        """Approval is a gate, not a record.

        A row with no approver is a *request*. If it conferred anything, the
        requester would be approving their own elevation by writing it.
        """
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        await _grant(pool, tenant_id, user_id, permissions=["roles:read"], approved=False)

        resp = await app_client.get("/api/v1/rbac/roles", headers=_auth(user_id, tenant_id))

        assert resp.status_code == 403, f"an unapproved elevation request conferred roles:read ({resp.status_code})"

    async def test_a_grant_to_another_user_does_not_elevate_this_one(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        _, other_user = await _tenant_with_user(pool, role="viewer")
        await _grant(pool, tenant_id, other_user, permissions=["roles:read"])

        resp = await app_client.get("/api/v1/rbac/roles", headers=_auth(user_id, tenant_id))

        assert resp.status_code == 403, f"one user's elevation elevated another ({resp.status_code})"

    async def test_an_elevated_permission_is_still_subject_to_conditions(self, app_client, pool) -> None:  # noqa: ANN001
        """Elevation and narrowing compose in the right order.

        If a grant were applied after conditions, elevation would be a way
        around every attribute rule a tenant configured.
        """
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        await _grant(pool, tenant_id, user_id, permissions=["roles:read"])
        await _condition(pool, tenant_id, permission="roles:read", operator="ip_in_cidr", value=MISSING_CIDR)

        resp = await app_client.get("/api/v1/rbac/roles", headers=_auth(user_id, tenant_id))

        assert resp.status_code == 403, f"an elevated permission escaped an attribute condition ({resp.status_code})"


class TestWorkloadIdentitiesAuthenticateAService:
    """`workload_identities` had no reader, so a row in it authenticated nothing."""

    async def _mint(self, pool, *, service: str, scopes: list[str]) -> str:
        from app.services.workload_identity import mint_workload_secret

        secret, prefix, digest = mint_workload_secret()
        async with pool.acquire() as conn:
            # Deployment-wide, stated: a row that names no tenant authority is
            # refused by the table, so these fixtures say what they are.
            await conn.execute(
                """
                INSERT INTO workload_identities (service, description, scopes, secret_hash, secret_prefix, all_tenants)
                VALUES ($1, $2, $3::text[], $4, $5, TRUE)
                """,
                service,
                "isolation suite",
                scopes,
                digest,
                prefix,
            )
        return secret

    async def test_a_workload_credential_authenticates_for_the_declared_tenant(self, app_client, pool) -> None:  # noqa: ANN001
        """The reproduce case: a row in the table is a usable credential."""
        from app.api.v1.deps import SERVICE_TENANT_HEADER

        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        secret = await self._mint(pool, service="agents", scopes=["alerts:read"])

        resp = await app_client.get(
            "/api/v1/alerts",
            headers={"Authorization": f"Bearer {secret}", SERVICE_TENANT_HEADER: tenant_id},
        )

        assert resp.status_code == 200, f"a workload identity did not authenticate; got {resp.status_code}. The table has no reader."

    async def test_a_workload_credential_naming_no_tenant_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        """One shared credential across tenants is a cross-tenant read, so the
        tenant is mandatory and absent means refuse, never 'no filter'."""
        secret = await self._mint(pool, service="agents", scopes=["alerts:read"])

        resp = await app_client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {secret}"})

        assert resp.status_code == 403, f"a workload credential with no tenant header was served ({resp.status_code})"

    async def test_a_revoked_workload_credential_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        from app.api.v1.deps import SERVICE_TENANT_HEADER

        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        secret = await self._mint(pool, service="agents", scopes=["alerts:read"])
        async with pool.acquire() as conn:
            await conn.execute("UPDATE workload_identities SET revoked_at = NOW() WHERE secret_prefix = $1", secret[:16])

        resp = await app_client.get(
            "/api/v1/alerts",
            headers={"Authorization": f"Bearer {secret}", SERVICE_TENANT_HEADER: tenant_id},
        )

        assert resp.status_code == 401, f"a revoked workload credential still authenticated ({resp.status_code})"

    async def test_a_workload_credential_is_held_to_its_own_scopes(self, app_client, pool) -> None:  # noqa: ANN001
        """A per-service credential exists so the ingest pipeline does not
        present the same authority as the agents worker."""
        from app.api.v1.deps import SERVICE_TENANT_HEADER

        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        secret = await self._mint(pool, service="ingest", scopes=["alerts:read"])

        resp = await app_client.post(
            "/api/v1/cases",
            headers={"Authorization": f"Bearer {secret}", SERVICE_TENANT_HEADER: tenant_id},
            json=_case_body(),
        )

        assert resp.status_code == 403, (
            f"a workload credential scoped to alerts:read created a case ({resp.status_code}); scopes are not enforced"
        )


class TestWorkloadIdentitiesAreBoundToTheirTenants:
    """A workload credential used to act for any tenant it named on the header.

    That is right for the agents worker, which triages every tenant on the
    deployment, and too much for a workload that serves one tenant or a few:
    a leaked credential reached every tenant. Each identity now carries
    either an explicit tenant allowlist or a separately granted
    deployment-wide flag, and the binding is checked on every request, after
    the credential and independently of its operation scopes.
    """

    async def _admin(self, pool) -> tuple[str, dict[str, str]]:  # noqa: ANN001
        tenant_id, user_id = await _tenant_with_user(pool, role="admin")
        return tenant_id, _auth(user_id, tenant_id)

    async def _mint(self, app_client, auth: dict[str, str], **authority) -> dict:  # noqa: ANN001
        resp = await app_client.post(
            "/api/v1/workload-identities",
            headers=auth,
            json={"service": "agents", "scopes": ["alerts:read"], **authority},
        )
        assert resp.status_code == 201, f"minting a workload identity failed: {resp.status_code} {resp.text}"
        return resp.json()

    async def _read_alerts(self, app_client, secret: str, tenant_id: str) -> int:  # noqa: ANN001
        from app.api.v1.deps import SERVICE_TENANT_HEADER

        resp = await app_client.get(
            "/api/v1/alerts",
            headers={"Authorization": f"Bearer {secret}", SERVICE_TENANT_HEADER: tenant_id},
        )
        return resp.status_code

    async def test_a_workload_bound_to_one_tenant_cannot_act_for_another(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_a, auth = await self._admin(pool)
        tenant_b, _ = await _tenant_with_user(pool, role="viewer")
        minted = await self._mint(app_client, auth, tenant_ids=[tenant_a])

        observed_1 = await self._read_alerts(app_client, minted["secret"], tenant_a)
        assert observed_1 == 200
        status_b = await self._read_alerts(app_client, minted["secret"], tenant_b)
        assert status_b == 403, f"a workload bound to tenant A acted for tenant B ({status_b})"

    async def test_a_deployment_wide_workload_still_acts_for_every_tenant(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_a, auth = await self._admin(pool)
        tenant_b, _ = await _tenant_with_user(pool, role="viewer")
        minted = await self._mint(app_client, auth, all_tenants=True)

        observed_2 = await self._read_alerts(app_client, minted["secret"], tenant_a)
        assert observed_2 == 200
        observed_3 = await self._read_alerts(app_client, minted["secret"], tenant_b)
        assert observed_3 == 200

    async def test_minting_without_a_tenant_authority_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        """Absent must not be the widest state: naming no tenant is refused, not deployment-wide."""
        _, auth = await self._admin(pool)

        resp = await app_client.post(
            "/api/v1/workload-identities",
            headers=auth,
            json={"service": "agents", "scopes": ["alerts:read"]},
        )

        assert resp.status_code == 422, f"a workload identity was minted with no tenant authority ({resp.status_code})"

    async def test_naming_both_a_tenant_list_and_every_tenant_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_a, auth = await self._admin(pool)

        resp = await app_client.post(
            "/api/v1/workload-identities",
            headers=auth,
            json={"service": "agents", "scopes": ["alerts:read"], "tenant_ids": [tenant_a], "all_tenants": True},
        )

        assert resp.status_code == 422

    async def test_an_administrator_cannot_bind_a_workload_to_a_tenant_outside_their_scope(self, app_client, pool) -> None:  # noqa: ANN001
        """The escalation a caller-named tenant list opens if nothing intersects it with scope."""
        _, auth = await self._admin(pool)
        someone_elses, _ = await _tenant_with_user(pool, role="viewer")

        resp = await app_client.post(
            "/api/v1/workload-identities",
            headers=auth,
            json={"service": "agents", "scopes": ["alerts:read"], "tenant_ids": [someone_elses]},
        )

        assert resp.status_code == 403, f"an administrator bound a workload to another tenant ({resp.status_code})"

    async def test_an_organisation_owner_can_bind_to_a_tenant_in_their_portfolio(self, app_client, pool) -> None:  # noqa: ANN001
        """The intersection narrows; it must not refuse what the MSSP model grants."""
        home, owner_id = await _tenant_with_user(pool, role="admin")
        managed, _ = await _tenant_with_user(pool, role="viewer")
        unmanaged, _ = await _tenant_with_user(pool, role="viewer")
        org_id = uuid.uuid4()
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO organizations (id, slug, name, home_tenant_id) VALUES ($1, $2, 'Managed security', $3)",
                org_id,
                f"wl-binding-{org_id.hex[:8]}",
                uuid.UUID(home),
            )
            await conn.execute("INSERT INTO organization_tenants (org_id, tenant_id) VALUES ($1, $2)", org_id, uuid.UUID(managed))
            await conn.execute(
                "INSERT INTO organization_members (id, org_id, user_id, org_role) VALUES ($1, $2, $3, 'owner')",
                uuid.uuid4(),
                org_id,
                uuid.UUID(owner_id),
            )
        auth = _auth(owner_id, home)

        managed_resp = await app_client.post(
            "/api/v1/workload-identities",
            headers=auth,
            json={"service": "agents", "scopes": ["alerts:read"], "tenant_ids": [managed]},
        )
        unmanaged_resp = await app_client.post(
            "/api/v1/workload-identities",
            headers=auth,
            json={"service": "agents", "scopes": ["alerts:read"], "tenant_ids": [managed, unmanaged]},
        )

        assert managed_resp.status_code == 201, f"an owner could not bind to a tenant they manage ({managed_resp.status_code})"
        assert unmanaged_resp.status_code == 403, "one tenant outside the portfolio did not refuse the whole binding"

    async def test_an_unknown_tenant_is_refused_exactly_like_one_out_of_scope(self, app_client, pool) -> None:  # noqa: ANN001
        """Same answer for both, so the route cannot be used to learn which tenant ids exist."""
        _, auth = await self._admin(pool)

        resp = await app_client.post(
            "/api/v1/workload-identities",
            headers=auth,
            json={"service": "agents", "scopes": ["alerts:read"], "tenant_ids": [str(uuid.uuid4())]},
        )

        assert resp.status_code == 403, f"a workload was bound to a tenant that does not exist ({resp.status_code})"

    async def test_rotation_keeps_the_binding(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_a, auth = await self._admin(pool)
        tenant_b, _ = await _tenant_with_user(pool, role="viewer")
        minted = await self._mint(app_client, auth, tenant_ids=[tenant_a])

        rotated = await app_client.post(f"/api/v1/workload-identities/{minted['identity']['id']}/rotate", headers=auth)
        assert rotated.status_code == 200
        new_secret = rotated.json()["secret"]

        observed_4 = await self._read_alerts(app_client, new_secret, tenant_a)
        assert observed_4 == 200
        observed_5 = await self._read_alerts(app_client, new_secret, tenant_b)
        assert observed_5 == 403
        assert rotated.json()["identity"]["tenant_ids"] == [tenant_a]

    async def test_issuance_and_rotation_record_the_tenant_scope(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_a, auth = await self._admin(pool)
        minted = await self._mint(app_client, auth, tenant_ids=[tenant_a])
        identity_id = minted["identity"]["id"]
        rotated = await app_client.post(f"/api/v1/workload-identities/{identity_id}/rotate", headers=auth)
        assert rotated.status_code == 200
        revoked = await app_client.delete(f"/api/v1/workload-identities/{identity_id}", headers=auth)
        assert revoked.status_code == 204

        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT action, changes FROM audit_log WHERE resource = 'workload_identity' AND resource_id = $1 ORDER BY created_at",
                identity_id,
            )
        import json

        recorded = {row["action"]: json.loads(row["changes"]) if isinstance(row["changes"], str) else row["changes"] for row in rows}
        assert set(recorded) == {"workload_identity:create", "workload_identity:rotate", "workload_identity:revoke"}
        for action, changes in recorded.items():
            assert changes["tenant_ids"] == [tenant_a], f"{action} did not record the tenant scope: {changes}"
            assert changes["all_tenants"] is False

    async def test_a_revoked_bound_workload_is_refused_for_its_own_tenant(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_a, auth = await self._admin(pool)
        minted = await self._mint(app_client, auth, tenant_ids=[tenant_a])
        revoked = await app_client.delete(f"/api/v1/workload-identities/{minted['identity']['id']}", headers=auth)
        assert revoked.status_code == 204

        observed_6 = await self._read_alerts(app_client, minted["secret"], tenant_a)
        assert observed_6 == 401


def _declared_credential(service: str = "agents") -> tuple[str, str]:
    """A secret as ``scripts/ensure_env.py`` generates it, and the API's declaration of it."""
    import hashlib
    import secrets as _secrets

    secret = f"aisoc_wl_{_secrets.token_hex(24)}"
    return secret, f"{service}:{secret[:16]}:{hashlib.sha256(secret.encode()).hexdigest()}"


class TestEachServiceStartsWithItsOwnCredential:
    """Installation provisions a credential per calling service (#2591).

    Every deployment ran on one shared service token: a leak anywhere was a
    leak everywhere, nothing said which service acted, and rotating it meant
    restarting everything. The installer now generates a secret per service
    and gives the API only its public half; the API records the identity when
    it starts. These run the API's real startup step against the real table
    and then authenticate through the real app.
    """

    @pytest_asyncio.fixture(autouse=True, loop_scope="module")
    async def _no_provisioned_identities(self, pool):  # noqa: ANN001
        async with pool.acquire() as conn:
            await conn.execute(
                "UPDATE workload_identities SET revoked_at = now() WHERE description = 'Provisioned at installation' AND revoked_at IS NULL"
            )

    async def _start_api(self, monkeypatch, *declarations: str) -> None:  # noqa: ANN001
        from app.main import _provision_workload_identities

        monkeypatch.setenv("AISOC_WORKLOAD_IDENTITIES", ",".join(declarations))
        await _provision_workload_identities()

    async def _get(self, app_client, secret: str, tenant_id: str, path: str = "/api/v1/alerts") -> int:  # noqa: ANN001
        from app.api.v1.deps import SERVICE_TENANT_HEADER

        resp = await app_client.get(path, headers={"Authorization": f"Bearer {secret}", SERVICE_TENANT_HEADER: tenant_id})
        return resp.status_code

    async def test_a_provisioned_credential_authenticates_as_its_service(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        secret, declaration = _declared_credential()

        await self._start_api(monkeypatch, declaration)

        observed_1 = await self._get(app_client, secret, tenant_id)
        assert observed_1 == 200
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT service, all_tenants, scopes, last_used_at FROM workload_identities"
                " WHERE secret_prefix = $1 AND revoked_at IS NULL",
                secret[:16],
            )
        assert row is not None, "startup did not provision the declared credential"
        assert row["service"] == "agents"
        assert row["all_tenants"] is True
        assert row["last_used_at"] is not None, "the request was not attributed to the provisioned identity"

    async def test_the_api_never_holds_the_secret_only_its_digest(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        secret, declaration = _declared_credential()
        assert secret not in declaration

        await self._start_api(monkeypatch, declaration)

        async with pool.acquire() as conn:
            stored = await conn.fetchval("SELECT secret_hash FROM workload_identities WHERE secret_prefix = $1", secret[:16])
        assert stored == declaration.rsplit(":", 1)[1]

    async def test_a_provisioned_service_is_refused_what_its_scopes_do_not_grant(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        from app.api.v1.deps import SERVICE_TENANT_HEADER

        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        secret, declaration = _declared_credential()
        await self._start_api(monkeypatch, declaration)

        resp = await app_client.post(
            "/api/v1/cases",
            headers={"Authorization": f"Bearer {secret}", SERVICE_TENANT_HEADER: tenant_id},
            json={"title": "should not be created", "severity": "low"},
        )

        assert resp.status_code == 403, f"the agents credential created a case it holds no scope for ({resp.status_code})"

    async def test_revoking_one_service_leaves_the_others_working(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        tenant_id, admin_id = await _tenant_with_user(pool, role="admin")
        admin = _auth(admin_id, tenant_id)
        agents_secret, declaration = _declared_credential()
        await self._start_api(monkeypatch, declaration)
        other = await app_client.post(
            "/api/v1/workload-identities",
            headers=admin,
            json={"service": "ueba", "scopes": ["alerts:read"], "all_tenants": True},
        )
        assert other.status_code == 201
        other_secret = other.json()["secret"]

        async with pool.acquire() as conn:
            agents_id = await conn.fetchval(
                "SELECT id::text FROM workload_identities WHERE secret_prefix = $1 AND revoked_at IS NULL", agents_secret[:16]
            )
        revoked = await app_client.delete(f"/api/v1/workload-identities/{agents_id}", headers=admin)
        assert revoked.status_code == 204

        observed_2 = await self._get(app_client, agents_secret, tenant_id)
        assert observed_2 == 401
        observed_3 = await self._get(app_client, other_secret, tenant_id)
        assert observed_3 == 200, "revoking the agents credential interrupted another service"

    async def test_restarting_the_api_does_not_restore_a_revoked_credential(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        tenant_id, admin_id = await _tenant_with_user(pool, role="admin")
        admin = _auth(admin_id, tenant_id)
        secret, declaration = _declared_credential()
        await self._start_api(monkeypatch, declaration)
        async with pool.acquire() as conn:
            identity_id = await conn.fetchval("SELECT id::text FROM workload_identities WHERE secret_prefix = $1", secret[:16])
        revoked = await app_client.delete(f"/api/v1/workload-identities/{identity_id}", headers=admin)
        assert revoked.status_code == 204

        await self._start_api(monkeypatch, declaration)

        observed_4 = await self._get(app_client, secret, tenant_id)
        assert observed_4 == 401, "a restart brought a revoked credential back"

    async def test_a_rotation_reflected_in_the_environment_is_not_provisioned_twice(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        tenant_id, admin_id = await _tenant_with_user(pool, role="admin")
        admin = _auth(admin_id, tenant_id)
        secret, declaration = _declared_credential()
        await self._start_api(monkeypatch, declaration)
        async with pool.acquire() as conn:
            identity_id = await conn.fetchval("SELECT id::text FROM workload_identities WHERE secret_prefix = $1", secret[:16])

        rotated = await app_client.post(f"/api/v1/workload-identities/{identity_id}/rotate", headers=admin)
        assert rotated.status_code == 200
        new_secret = rotated.json()["secret"]
        import hashlib

        await self._start_api(monkeypatch, f"agents:{new_secret[:16]}:{hashlib.sha256(new_secret.encode()).hexdigest()}")

        async with pool.acquire() as conn:
            live = await conn.fetchval(
                "SELECT count(*) FROM workload_identities"
                " WHERE service = 'agents' AND description = 'Provisioned at installation' AND revoked_at IS NULL"
            )
        assert live == 1, f"a rotation produced {live} live agents identities"
        observed_5 = await self._get(app_client, new_secret, tenant_id)
        assert observed_5 == 200

    async def test_an_undeclared_service_is_refused_rather_than_given_a_default_scope(self, monkeypatch) -> None:  # noqa: ANN001
        _, declaration = _declared_credential(service="fusion")

        with pytest.raises(RuntimeError, match="no provisioned scope set"):
            await self._start_api(monkeypatch, declaration)


class TestTheSharedServiceTokenIsACompatibilityMode:
    """``AISOC_SHARED_SERVICE_TOKEN=refuse`` turns the shared token off (#2591).

    New installs get ``refuse`` from the installer alongside the per-service
    credentials; an unset value keeps accepting it, so an upgrade does not lock
    a running deployment out of its own API.
    """

    SHARED = "shared-token-under-test-0123456789abcdef"

    async def _call(self, app_client, tenant_id: str) -> int:  # noqa: ANN001
        from app.api.v1.deps import SERVICE_TENANT_HEADER

        resp = await app_client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {self.SHARED}", SERVICE_TENANT_HEADER: tenant_id})
        return resp.status_code

    async def test_refuse_turns_the_shared_token_away(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", self.SHARED)
        monkeypatch.setenv("AISOC_SHARED_SERVICE_TOKEN", "refuse")

        observed_6 = await self._call(app_client, tenant_id)
        assert observed_6 == 401

    async def test_unset_keeps_accepting_it_for_existing_deployments(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", self.SHARED)
        monkeypatch.delenv("AISOC_SHARED_SERVICE_TOKEN", raising=False)

        observed_7 = await self._call(app_client, tenant_id)
        assert observed_7 == 200

    async def test_an_unrecognised_mode_fails_closed(self, app_client, pool, monkeypatch) -> None:  # noqa: ANN001
        tenant_id, _ = await _tenant_with_user(pool, role="viewer")
        monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", self.SHARED)
        monkeypatch.setenv("AISOC_SHARED_SERVICE_TOKEN", "refsue")

        observed_8 = await self._call(app_client, tenant_id)
        assert observed_8 == 401


async def _role_holding(pool, tenant_id: str, user_id: str, *, permissions: list[str]) -> None:  # noqa: ANN001
    """Give ``user_id`` a database-backed role holding exactly ``permissions``.

    Without this the only principals able to reach the access-conditions
    route are the wildcard roles, which hold everything and therefore
    satisfy any granter-scope check trivially -- a test written against one
    would pass whether the check existed or not.
    """
    role_id = str(uuid.uuid4())
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO roles (id, tenant_id, name, is_system) VALUES ($1::uuid, $2::uuid, $3, FALSE)",
            role_id,
            tenant_id,
            f"conditions-author-{role_id[:8]}",
        )
        await conn.execute(
            """
            INSERT INTO role_permissions (role_id, permission_id)
            SELECT $1::uuid, p.id FROM permissions p WHERE p.name = ANY($2::text[])
            """,
            role_id,
            permissions,
        )
        await conn.execute(
            "INSERT INTO user_roles (user_id, role_id) VALUES ($1::uuid, $2::uuid)",
            user_id,
            role_id,
        )


class TestAConditionCannotConstrainAuthorityTheCallerLacks:
    """A condition is a denial, and `role` chooses whose denial it is.

    `access_conditions:write` is a permission a tenant can delegate. Before
    this check, delegating it also delegated the ability to store a
    condition against `admin` -- so the holder could switch off an
    administrator's permission outright, and the administrator's only
    symptom would be their own access failing against a rule they have no
    route to edit. The same granter-scope rule the rest of this tree
    applies to conferral applies here turned around: you may not constrain
    authority you do not hold.
    """

    @staticmethod
    def _body(role: str | None) -> dict:
        return {
            "permission": "cases:write",
            "operator": "ip_in_cidr",
            "value": MATCHING_CIDR,
            "role": role,
        }

    async def test_scoping_a_condition_to_admin_is_refused(self, app_client, pool) -> None:  # noqa: ANN001
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        await _role_holding(pool, tenant_id, user_id, permissions=["access_conditions:write"])

        resp = await app_client.post(
            "/api/v1/access-conditions",
            headers=_auth(user_id, tenant_id),
            json=self._body("admin"),
        )

        assert resp.status_code == 403, (
            f"a principal holding only access_conditions:write stored a condition against the admin role "
            f"({resp.status_code}); it can switch off an administrator's permission"
        )

    async def test_the_same_caller_may_still_write_an_unscoped_condition(self, app_client, pool) -> None:  # noqa: ANN001
        """The negative control. A route that refused every write would
        satisfy the assertion above while removing the feature."""
        tenant_id, user_id = await _tenant_with_user(pool, role="viewer")
        await _role_holding(pool, tenant_id, user_id, permissions=["access_conditions:write"])

        resp = await app_client.post(
            "/api/v1/access-conditions",
            headers=_auth(user_id, tenant_id),
            json=self._body(None),
        )

        assert resp.status_code == 201, (
            f"a principal holding access_conditions:write could not write an unscoped condition ({resp.status_code}: {resp.text})"
        )
