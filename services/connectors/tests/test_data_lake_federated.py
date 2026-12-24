"""Federated search over a data lake, queried in place.

Each engine is driven through the connectors service's real
``POST /api/v1/connectors/{id}/query`` route (Snowflake through its connector,
since its host is derived from the account locator) against a loopback HTTP
server that answers in the shape each vendor documents:

* Athena's JSON protocol (``X-Amz-Target: AmazonAthena.*``), reached by boto3;
* Databricks' SQL Statement Execution API, including a pending statement and a
  second result chunk;
* BigQuery's ``jobs.query`` / ``getQueryResults`` after a service-account JWT
  exchange, including an incomplete first response;
* Snowflake's SQL API, including a 202 and a second partition.

These are the documented shapes, not the vendors' services: what is asserted
is the SQL each engine is sent and that its answer comes back as rows, and
that a failed query fails the source instead of reading as "no matches".
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

SECRET = "data-lake-federated-test-secret-at-least-32-chars"
SEEN: list[dict[str, Any]] = []
FAIL = {"athena": False, "databricks": False}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _console_jwt() -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(
        json.dumps(
            {"sub": "lake-test", "tenant_id": str(uuid.uuid4()), "role": "analyst", "type": "access", "exp": int(time.time()) + 600}
        ).encode()
    )
    sig = _b64(hmac.new(SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


class _Lake(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass

    def _send(self, code: int, body: Any) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self) -> Any:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        ctype = self.headers.get("Content-Type", "")
        if "x-www-form-urlencoded" in ctype:
            return {k: v[0] for k, v in parse_qs(raw).items()}
        return json.loads(raw) if raw else {}

    def _athena_execution(self) -> None:
        state = "FAILED" if FAIL["athena"] else "SUCCEEDED"
        self._send(200, {"QueryExecution": {"QueryExecutionId": "q-1", "Status": {"State": state, "StateChangeReason": "TABLE_NOT_FOUND"}}})

    def _athena_results(self) -> None:
        cols = [{"Name": "time_dt", "Type": "timestamp"}, {"Name": "src_ip", "Type": "varchar"}]
        rows = [
            {"Data": [{"VarCharValue": "time_dt"}, {"VarCharValue": "src_ip"}]},
            {"Data": [{"VarCharValue": "2026-12-22 10:00:00"}, {"VarCharValue": "203.0.113.7"}]},
        ]
        self._send(200, {"ResultSet": {"ResultSetMetadata": {"ColumnInfo": cols}, "Rows": rows}})

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        path = urlsplit(self.path).path
        target = self.headers.get("X-Amz-Target", "")
        body = self._body()
        SEEN.append({"method": "POST", "path": path, "target": target, "body": body, "auth": self.headers.get("Authorization", "")})
        # Athena speaks the JSON-target protocol in older botocore releases
        # and rest-json in current ones; the stand-in answers both.
        if target == "AmazonAthena.StartQueryExecution" or path == "/query-executions":
            return self._send(200, {"QueryExecutionId": "q-1"})
        if target == "AmazonAthena.GetQueryExecution":
            return self._athena_execution()
        if target == "AmazonAthena.GetQueryResults":
            return self._athena_results()
        if path == "/api/2.0/sql/statements":
            return self._send(200, {"statement_id": "st-1", "status": {"state": "PENDING"}})
        if path == "/token":
            return self._send(200, {"access_token": "bq-token", "expires_in": 3600, "token_type": "Bearer"})
        if path == "/bigquery/v2/projects/proj/queries":
            return self._send(200, {"jobComplete": False, "jobReference": {"projectId": "proj", "jobId": "job-1", "location": "US"}})
        if path == "/api/v2/statements":
            return self._send(202, {"statementHandle": "h-1", "message": "Asynchronous execution in progress."})
        return self._send(404, {"error": path})

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        SEEN.append({"method": "GET", "path": path, "query": query, "auth": self.headers.get("Authorization", "")})
        if path == "/query-executions/q-1":
            return self._athena_execution()
        if path == "/query-executions/q-1/results":
            return self._athena_results()
        if path == "/api/2.0/sql/statements/st-1":
            if FAIL["databricks"]:
                return self._send(
                    200, {"statement_id": "st-1", "status": {"state": "FAILED", "error": {"message": "TABLE_OR_VIEW_NOT_FOUND"}}}
                )
            return self._send(
                200,
                {
                    "statement_id": "st-1",
                    "status": {"state": "SUCCEEDED"},
                    "manifest": {"schema": {"columns": [{"name": "time_dt"}, {"name": "actor"}]}},
                    "result": {
                        "data_array": [["2026-12-22T10:00:00Z", "alice"]],
                        "next_chunk_internal_link": "/api/2.0/sql/statements/st-1/result/chunks/1",
                    },
                },
            )
        if path == "/api/2.0/sql/statements/st-1/result/chunks/1":
            return self._send(200, {"data_array": [["2026-12-22T10:01:00Z", "bob"]]})
        if path == "/bigquery/v2/projects/proj/queries/job-1":
            schema = {"fields": [{"name": "time_dt"}, {"name": "dst_ip"}]}
            # BigQuery can return fewer rows than maxResults (its page is also
            # capped by size) and names the rest with a pageToken.
            if query.get("pageToken") == ["p2"]:
                return self._send(
                    200, {"jobComplete": True, "schema": schema, "rows": [{"f": [{"v": "1.766397660E9"}, {"v": "198.51.100.10"}]}]}
                )
            return self._send(
                200,
                {
                    "jobComplete": True,
                    "schema": schema,
                    "rows": [{"f": [{"v": "1.766397600E9"}, {"v": "198.51.100.9"}]}],
                    "pageToken": "p2",
                    "totalRows": "2",
                },
            )
        if path == "/api/v2/statements/h-1":
            if query.get("partition") == ["1"]:
                return self._send(200, {"data": [["2026-12-22 10:02:00", "carol"]]})
            return self._send(
                200,
                {
                    "statementHandle": "h-1",
                    "resultSetMetaData": {
                        "rowType": [{"name": "TIME_DT"}, {"name": "ACTOR"}],
                        "partitionInfo": [{"rowCount": 1}, {"rowCount": 1}],
                    },
                    "data": [["2026-12-22 10:01:00", "dave"]],
                },
            )
        return self._send(404, {"error": path})


@pytest.fixture(scope="module")
def lake() -> Any:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Lake)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> httpx.AsyncClient:
    monkeypatch.setenv("SECRET_KEY", SECRET)
    monkeypatch.setenv("AISOC_CONNECTORS_DISABLE_SCHEDULER", "1")
    # The stand-in lake listens on loopback; the operator escape admits it.
    monkeypatch.setenv("AISOC_SSRF_ALLOW_HOSTS", "127.0.0.1")
    SEEN.clear()
    FAIL.update(athena=False, databricks=False)
    from app.main import app

    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://testserver")


QUERY = {
    "free_text": "mimikatz",
    "indicators": [{"field": "src_endpoint.ip", "operator": "eq", "value": "203.0.113.7"}],
    "since_seconds": 3600,
    "limit": 50,
}


async def _query(client: httpx.AsyncClient, auth: dict[str, Any], config: dict[str, Any]) -> httpx.Response:
    async with client as c:
        return await c.post(
            "/api/v1/connectors/data_lake/query",
            headers={"Authorization": f"Bearer {_console_jwt()}"},
            json={"auth_config": auth, "connector_config": config, "query": QUERY},
        )


@pytest.mark.asyncio
async def test_athena_runs_the_query_where_the_lake_is(client: httpx.AsyncClient, lake: str) -> None:
    resp = await _query(
        client,
        {"aws_access_key_id": "AKIDEXAMPLE", "aws_secret_access_key": "example-secret"},
        {
            "engine": "athena",
            "table": "amazon_security_lake_glue_db_us_east_1.cloud_trail_mgmt",
            "aws_region": "us-east-1",
            "athena_database": "amazon_security_lake_glue_db_us_east_1",
            "athena_output_location": "s3://aisoc-athena-results/",
            "athena_endpoint": lake,
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["rows"] == [{"_source": "data_lake:athena", "time_dt": "2026-12-22 10:00:00", "src_ip": "203.0.113.7"}]
    (start,) = [s for s in SEEN if s.get("target") == "AmazonAthena.StartQueryExecution" or s.get("path") == "/query-executions"]
    sql = start["body"]["QueryString"]
    assert sql.startswith(
        "SELECT * FROM amazon_security_lake_glue_db_us_east_1.cloud_trail_mgmt WHERE time_dt >= current_timestamp - INTERVAL '3600' SECOND"
    )
    assert (
        "LOWER(CAST(raw_data AS VARCHAR)) LIKE '%mimikatz%'" in sql
        and "src_endpoint.ip = '203.0.113.7'" in sql
        and sql.endswith("LIMIT 50")
    )
    assert start["body"]["ResultConfiguration"] == {"OutputLocation": "s3://aisoc-athena-results/"}
    assert start["auth"].startswith("AWS4-HMAC-SHA256"), "the request is SigV4-signed"


@pytest.mark.asyncio
async def test_a_failed_athena_query_fails_the_source(client: httpx.AsyncClient, lake: str) -> None:
    FAIL["athena"] = True
    resp = await _query(client, {}, {"engine": "athena", "table": "db.t", "aws_region": "us-east-1", "athena_endpoint": lake})
    assert resp.status_code == 502, "a failed query is a failed source, never an empty result"


@pytest.mark.asyncio
async def test_databricks_polls_the_statement_and_reads_every_chunk(client: httpx.AsyncClient, lake: str) -> None:
    resp = await _query(
        client,
        {"databricks_token": "dapi-example"},
        {"engine": "databricks", "table": "main.security.ocsf_events", "databricks_host": lake, "databricks_warehouse_id": "wh-1"},
    )
    assert resp.status_code == 200, resp.text
    assert [r["actor"] for r in resp.json()["rows"]] == ["alice", "bob"]
    (post,) = [s for s in SEEN if s["path"] == "/api/2.0/sql/statements" and s["method"] == "POST"]
    assert post["auth"] == "Bearer dapi-example"
    assert post["body"]["warehouse_id"] == "wh-1" and post["body"]["format"] == "JSON_ARRAY" and post["body"]["row_limit"] == 50
    assert "raw_data ILIKE '%mimikatz%' ESCAPE '\\\\'" in post["body"]["statement"]
    assert "INTERVAL 3600 SECONDS" in post["body"]["statement"]

    SEEN.clear()
    FAIL["databricks"] = True
    from app.main import app

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://t") as c:
        failed = await c.post(
            "/api/v1/connectors/data_lake/query",
            headers={"Authorization": f"Bearer {_console_jwt()}"},
            json={
                "auth_config": {"databricks_token": "dapi-example"},
                "connector_config": {
                    "engine": "databricks",
                    "table": "main.security.x",
                    "databricks_host": lake,
                    "databricks_warehouse_id": "wh-1",
                },
                "query": QUERY,
            },
        )
    assert failed.status_code == 502


@pytest.mark.asyncio
async def test_bigquery_exchanges_a_service_account_jwt_and_waits_for_the_job(client: httpx.AsyncClient, lake: str) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    sa = {"type": "service_account", "client_email": "aisoc@proj.iam.gserviceaccount.com", "private_key": pem, "token_uri": f"{lake}/token"}
    resp = await _query(
        client,
        {"service_account_json": json.dumps(sa)},
        {
            "engine": "bigquery",
            "table": "proj.security.ocsf_events",
            "bigquery_project": "proj",
            "bigquery_location": "US",
            "bigquery_api_base": lake,
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["rows"] == [
        {"_source": "data_lake:bigquery", "time_dt": "1.766397600E9", "dst_ip": "198.51.100.9"},
        {"_source": "data_lake:bigquery", "time_dt": "1.766397660E9", "dst_ip": "198.51.100.10"},
    ]
    (token,) = [s for s in SEEN if s["path"] == "/token"]
    assert token["body"]["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
    header, claims, _sig = token["body"]["assertion"].split(".")
    decoded = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
    assert decoded["iss"] == sa["client_email"] and decoded["aud"] == sa["token_uri"] and decoded["scope"].endswith("bigquery.readonly")
    (job,) = [s for s in SEEN if s["path"] == "/bigquery/v2/projects/proj/queries"]
    assert job["auth"] == "Bearer bq-token" and job["body"]["useLegacySql"] is False and job["body"]["location"] == "US"
    assert "TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 3600 SECOND)" in job["body"]["query"]
    polled = [s for s in SEEN if s["path"] == "/bigquery/v2/projects/proj/queries/job-1"]
    assert polled and polled[0]["query"]["location"] == ["US"]


@pytest.mark.asyncio
async def test_snowflake_answers_federated_search_from_its_lake_table(lake: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.connectors.snowflake import SnowflakeConnector
    from app.federated.query import QueryError, parse_unified_query
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    SEEN.clear()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    connector = SnowflakeConnector(
        account="ab12345", user="AISOC_SVC", private_key_pem=pem, warehouse="SEC_WH", lake_table="SECURITY.OCSF.EVENTS"
    )
    connector._base = lake  # the stand-in for https://<account>.snowflakecomputing.com
    rows = await connector.query(parse_unified_query(QUERY))
    assert [r["ACTOR"] for r in rows] == ["dave", "carol"], "202 polled, both partitions read"
    (post,) = [s for s in SEEN if s["path"] == "/api/v2/statements"]
    assert post["body"]["warehouse"] == "SEC_WH"
    assert "raw_data ILIKE '%mimikatz%' ESCAPE '\\\\'" in post["body"]["statement"]
    assert "DATEADD(second, -3600, CURRENT_TIMESTAMP())" in post["body"]["statement"]

    plain = SnowflakeConnector(account="ab12345", user="AISOC_SVC", private_key_pem=pem)
    with pytest.raises(QueryError, match="lake_table"):
        await plain.query(parse_unified_query(QUERY))


def test_both_connectors_advertise_federated_search() -> None:
    from app.connectors import CONNECTOR_REGISTRY

    assert CONNECTOR_REGISTRY["data_lake"].supports_federated_search
    assert CONNECTOR_REGISTRY["snowflake"].supports_federated_search
