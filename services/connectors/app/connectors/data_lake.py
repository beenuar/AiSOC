"""Query the customer's security data lake in place, from federated search.

Many estates keep security telemetry in their own lake rather than a SIEM:
Amazon Security Lake (OCSF in S3, queried with Athena), a Databricks
lakehouse, or BigQuery. Copying it into AiSOC to search it would duplicate the
largest dataset they own. This connector does not copy anything: federated
search translates its ``UnifiedQuery`` into the engine's SQL
(:mod:`app.federated.translators.lake_sql`) and runs it where the data lives,
returning rows tagged with this source. It polls nothing.

Engines and how each is called, per the vendor's published REST API:

* ``athena``: ``StartQueryExecution``, ``GetQueryExecution`` until the state
  is final, then ``GetQueryResults`` (via boto3, which signs with SigV4).
  Amazon Security Lake's OCSF tables are queried this way.
* ``databricks``: the SQL Statement Execution API,
  ``POST /api/2.0/sql/statements`` with a warehouse id, polled by statement id,
  results inline as JSON arrays (following ``next_chunk_internal_link``).
* ``bigquery``: ``jobs.query`` (``POST /bigquery/v2/projects/{p}/queries``),
  polled with ``getQueryResults`` while ``jobComplete`` is false, after a
  service-account JWT is exchanged for an access token at the key's
  ``token_uri``.

Snowflake is not here: the existing Snowflake connector already holds the
key-pair credentials and runs SQL, so it answers federated search itself.

A failure raises, so the API reports this source as failed rather than
returning an empty list that reads as "no matches".
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Any

import httpx

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field
from app.federated.query import QueryError, UnifiedQuery
from app.federated.translators.lake_sql import Dialect, to_lake_sql

ENGINES = ("athena", "databricks", "bigquery")
#: How long one query may run before the source is reported as timed out.
QUERY_TIMEOUT_SECONDS = 60.0
_POLL_SECONDS = 1.0


class LakeQueryFailed(RuntimeError):
    """The engine accepted the query and then failed it, or never finished."""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class DataLakeConnector(BaseConnector):
    """Federated search over Amazon Security Lake (Athena), Databricks or BigQuery."""

    connector_id = "data_lake"
    connector_name = "Security Data Lake (query in place)"
    connector_category = "siem"
    supports_federated_search = True

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Search your own security data lake from federated search without copying it: "
                "Amazon Security Lake through Athena, a Databricks SQL warehouse, or BigQuery. "
                "Queries run where the data lives; nothing is polled or stored."
            ),
            docs_url="/docs/connectors/data-lake",
            fields=[
                Field(
                    "engine",
                    "select",
                    "Engine",
                    options=[
                        {"value": "athena", "label": "Amazon Security Lake (Athena)"},
                        {"value": "databricks", "label": "Databricks SQL warehouse"},
                        {"value": "bigquery", "label": "BigQuery"},
                    ],
                ),
                Field(
                    "table",
                    "string",
                    "Table",
                    placeholder="amazon_security_lake_glue_db_us_east_1.amazon_security_lake_table_us_east_1_cloud_trail_mgmt_2_0",
                ),
                Field("time_column", "string", "Time column", required=False, default="time_dt"),
                Field("text_column", "string", "Free-text column", required=False, default="raw_data"),
                Field("aws_region", "string", "AWS region (Athena)", required=False, placeholder="us-east-1"),
                Field("aws_access_key_id", "string", "AWS access key id (Athena)", required=False),
                Field("aws_secret_access_key", "secret", "AWS secret access key (Athena)", required=False),
                Field("athena_workgroup", "string", "Athena workgroup", required=False, default="primary"),
                Field("athena_output_location", "string", "Athena results location (s3://...)", required=False),
                Field("athena_database", "string", "Athena database", required=False),
                Field(
                    "databricks_host",
                    "string",
                    "Databricks workspace URL",
                    required=False,
                    placeholder="https://adb-123.4.azuredatabricks.net",
                ),
                Field("databricks_token", "secret", "Databricks token", required=False),
                Field("databricks_warehouse_id", "string", "SQL warehouse id", required=False),
                Field("bigquery_project", "string", "BigQuery project", required=False),
                Field("bigquery_location", "string", "BigQuery location", required=False, placeholder="US"),
                Field("service_account_json", "secret", "Service account key JSON (BigQuery)", required=False),
            ],
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.QUERY_LOGS,)

    def __init__(
        self,
        engine: str,
        table: str,
        time_column: str = "time_dt",
        text_column: str = "raw_data",
        aws_region: str | None = None,
        aws_access_key_id: str | None = None,
        aws_secret_access_key: str | None = None,
        athena_workgroup: str = "primary",
        athena_output_location: str | None = None,
        athena_database: str | None = None,
        athena_endpoint: str | None = None,
        databricks_host: str | None = None,
        databricks_token: str | None = None,
        databricks_warehouse_id: str | None = None,
        bigquery_project: str | None = None,
        bigquery_location: str | None = None,
        bigquery_api_base: str = "https://bigquery.googleapis.com",
        service_account_json: str | None = None,
    ) -> None:
        if engine not in ENGINES:
            raise ValueError(f"engine must be one of {', '.join(ENGINES)}, got {engine!r}")
        missing = {
            "athena": [("aws_region", aws_region)],
            "databricks": [
                ("databricks_host", databricks_host),
                ("databricks_token", databricks_token),
                ("databricks_warehouse_id", databricks_warehouse_id),
            ],
            "bigquery": [("bigquery_project", bigquery_project), ("service_account_json", service_account_json)],
        }[engine]
        absent = [name for name, value in missing if not value]
        if absent:
            raise ValueError(f"engine {engine!r} needs {', '.join(absent)}")
        # Checked against the engines above, so it is one of the SQL dialects.
        self._engine: Dialect = engine  # type: ignore[assignment]
        self._table = table
        self._time_column = time_column or "time_dt"
        self._text_column = text_column or "raw_data"
        self._aws = {"region": aws_region, "key": aws_access_key_id, "secret": aws_secret_access_key, "endpoint": athena_endpoint}
        self._athena = {"workgroup": athena_workgroup or "primary", "output": athena_output_location, "database": athena_database}
        self._databricks = {"host": (databricks_host or "").rstrip("/"), "token": databricks_token, "warehouse": databricks_warehouse_id}
        self._bigquery = {
            "project": bigquery_project,
            "location": bigquery_location,
            "base": bigquery_api_base.rstrip("/"),
            "key": service_account_json,
        }

    # ------------------------------------------------------------------ SQL

    def translate(self, unified: UnifiedQuery) -> str:
        return to_lake_sql(
            unified,
            dialect=self._engine,
            table=self._table,
            time_column=self._time_column,
            text_column=self._text_column,  # type: ignore[arg-type]
        )

    async def query(self, unified: UnifiedQuery) -> list[dict[str, Any]]:
        sql = self.translate(unified)
        if self._engine == "athena":
            rows = await asyncio.to_thread(self._athena_run, sql, unified.limit)
        elif self._engine == "databricks":
            rows = await self._databricks_run(sql, unified.limit)
        else:
            rows = await self._bigquery_run(sql, unified.limit)
        return [{"_source": f"data_lake:{self._engine}", **row} for row in rows[: unified.limit]]

    async def test_connection(self) -> dict[str, Any]:
        try:
            unified = UnifiedQuery(free_text="aisoc-connection-test", since_seconds=60, limit=1)
            await self.query(unified)
            return {"success": True, "connector": self.connector_id, "engine": self._engine}
        except (QueryError, LakeQueryFailed, httpx.HTTPError, ValueError) as exc:
            return {"success": False, "connector": self.connector_id, "engine": self._engine, "error": str(exc)[:300]}
        except Exception as exc:  # noqa: BLE001 - a test reports, it does not raise
            return {"success": False, "connector": self.connector_id, "engine": self._engine, "error": type(exc).__name__}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        # Query in place: this connector never copies the lake into AiSOC.
        return []

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "source": self.connector_id,
            "title": "Data lake row",
            "severity": "info",
            "raw_event": raw,
            "created_at": raw.get(self._time_column),
        }

    # --------------------------------------------------------------- Athena

    def _athena_client(self) -> Any:
        import boto3

        kwargs: dict[str, Any] = {"region_name": self._aws["region"]}
        if self._aws["endpoint"]:
            kwargs["endpoint_url"] = self._aws["endpoint"]
        if self._aws["key"] and self._aws["secret"]:
            kwargs["aws_access_key_id"] = self._aws["key"]
            kwargs["aws_secret_access_key"] = self._aws["secret"]
        return boto3.client("athena", **kwargs)

    def _athena_run(self, sql: str, limit: int) -> list[dict[str, Any]]:
        client = self._athena_client()
        start: dict[str, Any] = {"QueryString": sql, "WorkGroup": self._athena["workgroup"]}
        if self._athena["database"]:
            start["QueryExecutionContext"] = {"Database": self._athena["database"]}
        if self._athena["output"]:
            start["ResultConfiguration"] = {"OutputLocation": self._athena["output"]}
        qid = client.start_query_execution(**start)["QueryExecutionId"]
        deadline = time.monotonic() + QUERY_TIMEOUT_SECONDS
        while True:
            status = client.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
            state = status.get("State")
            if state == "SUCCEEDED":
                break
            if state in ("FAILED", "CANCELLED"):
                raise LakeQueryFailed(f"Athena query {state.lower()}: {status.get('StateChangeReason', '')}"[:400])
            if time.monotonic() > deadline:
                client.stop_query_execution(QueryExecutionId=qid)
                raise LakeQueryFailed(f"Athena query did not finish in {QUERY_TIMEOUT_SECONDS:.0f}s")
            time.sleep(_POLL_SECONDS)
        rows: list[dict[str, Any]] = []
        columns: list[str] = []
        token: str | None = None
        first_page = True
        while len(rows) < limit:
            req: dict[str, Any] = {"QueryExecutionId": qid, "MaxResults": min(1000, limit + 1)}
            if token:
                req["NextToken"] = token
            page = client.get_query_results(**req)
            result = page["ResultSet"]
            if not columns:
                columns = [c["Name"] for c in result["ResultSetMetadata"]["ColumnInfo"]]
            data = result.get("Rows", [])
            if first_page and data:
                # A SELECT's first row is the header, as Athena documents.
                data = data[1:]
            first_page = False
            for row in data:
                values = [cell.get("VarCharValue") for cell in row.get("Data", [])]
                rows.append(dict(zip(columns, values, strict=False)))
            token = page.get("NextToken")
            if not token:
                break
        return rows

    # ----------------------------------------------------------- Databricks

    async def _databricks_run(self, sql: str, limit: int) -> list[dict[str, Any]]:
        host = self._databricks["host"]
        headers = {"Authorization": f"Bearer {self._databricks['token']}", "Content-Type": "application/json"}
        body = {
            "statement": sql,
            "warehouse_id": self._databricks["warehouse"],
            "wait_timeout": "30s",
            "on_wait_timeout": "CONTINUE",
            "disposition": "INLINE",
            "format": "JSON_ARRAY",
            "row_limit": limit,
        }
        async with httpx.AsyncClient(timeout=QUERY_TIMEOUT_SECONDS + 10, follow_redirects=False) as client:
            resp = await client.post(f"{host}/api/2.0/sql/statements", headers=headers, json=body)
            resp.raise_for_status()
            payload = resp.json()
            deadline = time.monotonic() + QUERY_TIMEOUT_SECONDS
            while (payload.get("status") or {}).get("state") in ("PENDING", "RUNNING"):
                if time.monotonic() > deadline:
                    await client.post(f"{host}/api/2.0/sql/statements/{payload['statement_id']}/cancel", headers=headers)
                    raise LakeQueryFailed(f"Databricks statement did not finish in {QUERY_TIMEOUT_SECONDS:.0f}s")
                await asyncio.sleep(_POLL_SECONDS)
                resp = await client.get(f"{host}/api/2.0/sql/statements/{payload['statement_id']}", headers=headers)
                resp.raise_for_status()
                payload = resp.json()
            state = (payload.get("status") or {}).get("state")
            if state != "SUCCEEDED":
                error = ((payload.get("status") or {}).get("error") or {}).get("message", "")
                raise LakeQueryFailed(f"Databricks statement {str(state).lower()}: {error}"[:400])
            columns = [c["name"] for c in ((payload.get("manifest") or {}).get("schema") or {}).get("columns", [])]
            result = payload.get("result") or {}
            rows = [dict(zip(columns, r, strict=False)) for r in result.get("data_array") or []]
            link = result.get("next_chunk_internal_link")
            while link and len(rows) < limit:
                resp = await client.get(f"{host}{link}", headers=headers)
                resp.raise_for_status()
                chunk = resp.json()
                rows.extend(dict(zip(columns, r, strict=False)) for r in chunk.get("data_array") or [])
                link = chunk.get("next_chunk_internal_link")
        return rows

    # ------------------------------------------------------------- BigQuery

    async def _bigquery_token(self, client: httpx.AsyncClient) -> str:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        try:
            key = json.loads(self._bigquery["key"] or "")
            token_uri = key["token_uri"]
            email = key["client_email"]
            private_key = serialization.load_pem_private_key(key["private_key"].encode(), password=None)
        except (ValueError, KeyError, TypeError) as exc:
            raise LakeQueryFailed(f"the BigQuery service account key is not usable: {type(exc).__name__}") from exc
        now = int(time.time())
        claims = {
            "iss": email,
            "scope": "https://www.googleapis.com/auth/bigquery.readonly",
            "aud": token_uri,
            "iat": now,
            "exp": now + 3600,
        }
        signing_input = (
            _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
            + "."
            + _b64url(json.dumps(claims, separators=(",", ":")).encode())
        ).encode()
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr,call-arg]
        assertion = signing_input.decode() + "." + _b64url(signature)
        resp = await client.post(token_uri, data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion})
        resp.raise_for_status()
        return str(resp.json()["access_token"])

    async def _bigquery_run(self, sql: str, limit: int) -> list[dict[str, Any]]:
        project, base = self._bigquery["project"], self._bigquery["base"]
        async with httpx.AsyncClient(timeout=QUERY_TIMEOUT_SECONDS + 10, follow_redirects=False) as client:
            headers = {"Authorization": f"Bearer {await self._bigquery_token(client)}"}
            body: dict[str, Any] = {"query": sql, "useLegacySql": False, "maxResults": limit, "timeoutMs": 30000}
            if self._bigquery["location"]:
                body["location"] = self._bigquery["location"]
            resp = await client.post(f"{base}/bigquery/v2/projects/{project}/queries", headers=headers, json=body)
            resp.raise_for_status()
            payload = resp.json()
            deadline = time.monotonic() + QUERY_TIMEOUT_SECONDS
            job = payload.get("jobReference") or {}
            while not payload.get("jobComplete"):
                if time.monotonic() > deadline:
                    raise LakeQueryFailed(f"BigQuery job did not finish in {QUERY_TIMEOUT_SECONDS:.0f}s")
                await asyncio.sleep(_POLL_SECONDS)
                params: dict[str, Any] = {"maxResults": limit, "timeoutMs": 10000}
                if job.get("location"):
                    params["location"] = job["location"]
                resp = await client.get(f"{base}/bigquery/v2/projects/{project}/queries/{job['jobId']}", headers=headers, params=params)
                resp.raise_for_status()
                payload = resp.json()
            errors = payload.get("errors")
            if errors:
                raise LakeQueryFailed(f"BigQuery: {errors[0].get('message', '')}"[:400])
            columns = [f["name"] for f in ((payload.get("schema") or {}).get("fields") or [])]
            raw = list(payload.get("rows") or [])
            # A page is capped by size as well as by maxResults, so BigQuery
            # can stop short and name the rest with a pageToken: follow it
            # until the analyst's row limit is met or the job has no more.
            token = payload.get("pageToken")
            while token and len(raw) < limit:
                params = {"maxResults": limit - len(raw), "pageToken": token}
                if job.get("location"):
                    params["location"] = job["location"]
                resp = await client.get(f"{base}/bigquery/v2/projects/{project}/queries/{job['jobId']}", headers=headers, params=params)
                resp.raise_for_status()
                page = resp.json()
                raw.extend(page.get("rows") or [])
                token = page.get("pageToken")
            return [dict(zip(columns, [cell.get("v") for cell in row.get("f", [])], strict=False)) for row in raw[:limit]]


__all__ = ["DataLakeConnector", "LakeQueryFailed"]
