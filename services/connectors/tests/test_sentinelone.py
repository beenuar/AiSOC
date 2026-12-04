"""SentinelOne connector normalization.

The S1 Threats API hands the file hash on every detection (`threatInfo.sha256`
/ `sha1` / `md5`), but `normalize()` only lifted host / user / src_ip — the hash
stayed in `raw_event` and never became a typed IOC, so an operator saw "no file
hashes supplied" when one was supplied, and the hash was never enriched, swept
or scored. These pin that the hash is lifted into the canonical-envelope keys
the pipeline already types as a hash (`sha256`/`sha1`/`md5`, see
`app.context.bundle._HASH_KEYS`), as the sibling EDR connectors do (eset,
cisco_meraki, cisco_secure_endpoint, withsecure).
"""

from __future__ import annotations

from app.connectors.sentinelone import SentinelOneConnector


def _conn() -> SentinelOneConnector:
    return SentinelOneConnector(api_token="t", base_url="https://usea1.sentinelone.net")


# A real S1 threat shape (hash values taken from a live detection on the stand).
_THREAT = {
    "id": "99887766",
    "threatInfo": {
        "threatName": "doublecmd.exe",
        "classification": "Malware",
        "confidenceLevel": "malicious",
        "sha1": "17bdf57734adb6d4bc378788a13985dc45d34e52",
        "sha256": "06bd48bdda63ed2cddfbc5bdbfdf4275f4706e1e1cd270d8e67c45f20ec81b6f",
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "filePath": "C:\\Users\\i.seniuk\\Downloads\\doublecmd.exe",
        "processUser": "TARGET\\i.seniuk",
        "createdAt": "2026-12-03T06:00:00Z",
    },
    "agentRealtimeInfo": {
        "agentComputerName": "AU-IMSENIUK",
        "agentIpV4": "10.0.0.5",
    },
}


def test_normalize_lifts_the_file_hash() -> None:
    out = _conn().normalize(_THREAT)
    assert out["sha256"] == "06bd48bdda63ed2cddfbc5bdbfdf4275f4706e1e1cd270d8e67c45f20ec81b6f"
    assert out["sha1"] == "17bdf57734adb6d4bc378788a13985dc45d34e52"
    assert out["md5"] == "d41d8cd98f00b204e9800998ecf8427e"


def test_hash_is_lowercased() -> None:
    threat = {"threatInfo": {"sha256": "06BD48BDDA63ED2CDDFBC5BDBFDF4275F4706E1E1CD270D8E67C45F20EC81B6F"}}
    assert _conn().normalize(threat)["sha256"] == "06bd48bdda63ed2cddfbc5bdbfdf4275f4706e1e1cd270d8e67c45f20ec81b6f"


def test_absent_or_junk_hash_is_empty_not_crash() -> None:
    # Behavioural detections carry no file hash — emit empty, never crash.
    out = _conn().normalize({"threatInfo": {"threatName": "apt.systemd.daily"}})
    assert out["sha256"] == ""
    assert out["sha1"] == ""
    assert out["md5"] == ""
    # A non-hex value is not a hash.
    assert _conn().normalize({"threatInfo": {"sha256": "N/A"}})["sha256"] == ""


def test_existing_fields_still_present() -> None:
    out = _conn().normalize(_THREAT)
    assert out["hostname"] == "AU-IMSENIUK"
    assert out["src_ip"] == "10.0.0.5"
    assert out["actor"] == "TARGET\\i.seniuk"
    assert out["raw_event"] is _THREAT
