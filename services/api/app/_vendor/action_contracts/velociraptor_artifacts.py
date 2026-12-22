"""Which Velociraptor artifacts an investigation may collect, and which to pick.

The allow-list
--------------
``collect_client`` will schedule any artifact the server knows, and the server
knows artifacts that kill processes, download and run tools, and quarantine
hosts. ``capture_forensics`` is graded as a read of one host's state, so it may
only schedule artifacts that read: every entry here was checked against its
definition in ``Velocidex/velociraptor`` ``artifacts/definitions`` and none
declares ``tools:`` or calls ``execve``. ``Windows.Sysinternals.Autoruns``
(downloads and runs a binary) and ``Linux.Sys.Services`` (runs ``systemctl``)
were left out for that reason, not overlooked. Some entries upload files
(scheduled task XML, crontabs, authorized_keys): copying evidence off the host
is the verb, and the contract's note says so.

The plan
--------
:func:`plan_collection` turns what an investigation found (the ATT&CK stages
the alert maps to, and the host's operating system) into the artifacts worth
collecting, each with the reason it was chosen. That is the part a responder
would otherwise do from memory at 02:00: C2 wants the process tree, live
connections and DNS cache; persistence wants scheduled tasks, services, Run
keys and WMI subscriptions. A baseline (client info, processes, connections)
is always included, because every other artifact is read against it.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class ForensicArtifact:
    name: str
    os: str  # "windows" | "linux" | "darwin" | "any"
    purpose: str
    stages: tuple[str, ...] = ()
    baseline: bool = False
    uploads_files: bool = False


#: Stage names as ``services/agents`` writes them (ATT&CK tactic names).
_C2 = "Command and Control"
_EXFIL = "Exfiltration"
_PERSIST = "Persistence"
_CRED = "Credential Access"
_LATERAL = "Lateral Movement"
_EXEC = "Execution"
_PRIVESC = "Privilege Escalation"
_EVASION = "Defense Evasion"
_INITIAL = "Initial Access"

ARTIFACTS: tuple[ForensicArtifact, ...] = (
    ForensicArtifact("Generic.Client.Info", "any", "Host identity, OS build and the Velociraptor client's own state.", baseline=True),
    ForensicArtifact("Generic.System.Pstree", "any", "Process tree with parent chains.", (_EXEC, _C2, _PRIVESC)),
    # Windows
    ForensicArtifact("Windows.System.Pslist", "windows", "Running processes with command lines and hashes.", baseline=True),
    ForensicArtifact("Windows.Network.NetstatEnriched", "windows", "Live connections joined to the owning process.", baseline=True),
    ForensicArtifact("Windows.System.DNSCache", "windows", "Recently resolved names, which outlive the connection.", (_C2, _EXFIL)),
    ForensicArtifact(
        "Windows.System.TaskScheduler", "windows", "Scheduled tasks and their actions.", (_PERSIST, _EXEC, _PRIVESC), uploads_files=True
    ),
    ForensicArtifact("Windows.System.Services", "windows", "Installed services and their binaries.", (_PERSIST, _PRIVESC)),
    ForensicArtifact("Windows.Sys.StartupItems", "windows", "Run keys and startup folders.", (_PERSIST,), uploads_files=True),
    ForensicArtifact("Windows.Persistence.PermanentWMIEvents", "windows", "Permanent WMI event subscriptions.", (_PERSIST, _EVASION)),
    ForensicArtifact("Windows.Forensics.Prefetch", "windows", "What ran and when, from prefetch.", (_EXEC, _LATERAL, _INITIAL)),
    ForensicArtifact(
        "Windows.Detection.Amcache",
        "windows",
        "Executables that were present, with hashes.",
        (_EXEC, _INITIAL, _EVASION),
        uploads_files=True,
    ),
    ForensicArtifact("Windows.EventLogs.PowershellScriptblock", "windows", "PowerShell script blocks that ran.", (_EXEC, _EVASION, _C2)),
    ForensicArtifact("Windows.EventLogs.RDPAuth", "windows", "RDP and network logons.", (_LATERAL, _CRED, _INITIAL)),
    ForensicArtifact("Windows.Sys.Users", "windows", "Local accounts and their last logon.", (_CRED, _PERSIST, _PRIVESC)),
    # Linux
    ForensicArtifact("Linux.Sys.Pslist", "linux", "Running processes with command lines.", baseline=True),
    ForensicArtifact("Linux.Network.NetstatEnriched", "linux", "Live connections joined to the owning process.", baseline=True),
    ForensicArtifact("Linux.Sys.Crontab", "linux", "Crontab entries for every user.", (_PERSIST, _EXEC), uploads_files=True),
    ForensicArtifact(
        "Linux.Ssh.AuthorizedKeys", "linux", "SSH authorized_keys for every user.", (_PERSIST, _LATERAL, _CRED), uploads_files=True
    ),
    ForensicArtifact("Linux.Sys.BashHistory", "linux", "Shell history.", (_EXEC, _EXFIL, _C2, _LATERAL)),
    ForensicArtifact("Linux.Sys.LastUserLogin", "linux", "Recent logins from wtmp.", (_LATERAL, _CRED, _INITIAL)),
    ForensicArtifact("Linux.Sys.Users", "linux", "Local accounts.", (_CRED, _PERSIST, _PRIVESC)),
    # macOS
    ForensicArtifact("MacOS.Network.Netstat", "darwin", "Live connections.", baseline=True),
)

BY_NAME: dict[str, ForensicArtifact] = {a.name: a for a in ARTIFACTS}

#: ATT&CK tactic ids for the stages above. Cases and alerts carry tactics as
#: names, slugs (``command-and-control``) or ids (``TA0011``) depending on
#: the source, and all three must plan the same collection.
_TACTIC_IDS = {
    "TA0001": _INITIAL,
    "TA0002": _EXEC,
    "TA0003": _PERSIST,
    "TA0004": _PRIVESC,
    "TA0005": _EVASION,
    "TA0006": _CRED,
    "TA0008": _LATERAL,
    "TA0010": _EXFIL,
    "TA0011": _C2,
}
_TACTIC_SLUGS = {name.lower().replace(" ", "-"): name for name in _TACTIC_IDS.values()}


def normalise_stage(value: str) -> str:
    """``TA0011``, ``command-and-control`` and ``Command and Control`` alike."""
    text = (value or "").strip()
    if text.upper() in _TACTIC_IDS:
        return _TACTIC_IDS[text.upper()]
    slug = text.lower().replace("_", "-").replace(" ", "-")
    return _TACTIC_SLUGS.get(slug, text)


#: How Velociraptor names the OS in ``os_info.system``, and the spellings an
#: alert carries.
_OS_ALIASES = {
    "windows": "windows",
    "win": "windows",
    "linux": "linux",
    "darwin": "darwin",
    "macos": "darwin",
    "mac": "darwin",
    "osx": "darwin",
}


def normalise_os(value: str | None) -> str:
    return _OS_ALIASES.get((value or "").strip().lower(), "")


def _fits(artifact: ForensicArtifact, os_name: str) -> bool:
    return artifact.os == "any" or artifact.os == os_name


def refused_artifacts(names: Iterable[str]) -> list[str]:
    """Names that are not on the allow-list, in the order given."""
    return [n for n in names if n not in BY_NAME]


def plan_collection(stages: Iterable[str], os_name: str | None = None) -> list[dict[str, str]]:
    """The artifacts to collect for these stages on this OS, each with a reason.

    With no OS known the plan holds only the OS-independent artifacts. Not
    every OS-specific definition carries a precondition (``Windows.Forensics.
    Prefetch`` and ``Linux.Sys.BashHistory`` do not), so scheduling Windows
    artifacts on a Linux host is not reliably a no-op. The executor resolves
    the client before it plans, and the client record names its OS, so a
    real collection always plans with one.
    """
    os_key = normalise_os(os_name)
    wanted = {normalise_stage(s) for s in stages if s and s.strip()}
    plan: list[dict[str, str]] = []
    for artifact in ARTIFACTS:
        if not _fits(artifact, os_key):
            continue
        if artifact.baseline:
            plan.append({"artifact": artifact.name, "reason": f"Baseline. {artifact.purpose}"})
            continue
        matched = [s for s in artifact.stages if s in wanted]
        if matched:
            plan.append({"artifact": artifact.name, "reason": f"{', '.join(matched)}. {artifact.purpose}"})
    return plan


def catalogue() -> list[dict[str, object]]:
    return [
        {
            "name": a.name,
            "os": a.os,
            "purpose": a.purpose,
            "stages": list(a.stages),
            "baseline": a.baseline,
            "uploads_files": a.uploads_files,
        }
        for a in ARTIFACTS
    ]
