#!/usr/bin/env python3
"""Bring the compose stack up and wait for the services that are meant to stay up.

`docker compose up --wait` fails when any container exits, including a
one-shot that exited 0 because it finished its job. `ollama-pull` is exactly
that: it pulls the model and exits 0 whether or not the pull worked, by
design (see its comment in docker-compose.yml). So every `up --wait` over the
whole stack failed with "container aisoc-ollama-pull exited (0)" before
anything was graded. The weekly chaos workflow had failed that way on every
run since 2026-11-23: five weeks of store-outage grading that graded nothing.

This starts the one-shot services (`restart: "no"`) without waiting on them,
then waits on everything else by name, so a crashed long-running service
still fails the step and a finished one-shot does not.

    python3 scripts/compose_up_wait.py [--profile full] [--timeout 300]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import Any


def split_services(config: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(long-running, one-shot) service names from `docker compose config` JSON."""
    long_running: list[str] = []
    one_shot: list[str] = []
    for name, service in sorted((config.get("services") or {}).items()):
        restart = str((service or {}).get("restart") or "").strip().strip('"').lower()
        (one_shot if restart == "no" else long_running).append(name)
    return long_running, one_shot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", action="append", default=[], help="compose profile to enable (repeatable)")
    parser.add_argument("--timeout", type=int, default=300, help="seconds to wait for health (default 300)")
    args = parser.parse_args(argv)

    base = ["docker", "compose"]
    for profile in args.profile:
        base += ["--profile", profile]

    config = json.loads(subprocess.run([*base, "config", "--format", "json"], check=True, capture_output=True, text=True).stdout)
    long_running, one_shot = split_services(config)
    if not long_running:
        print("compose-up-wait: the compose config has no long-running services", file=sys.stderr)
        return 1

    if one_shot:
        print(f"compose-up-wait: starting one-shot services without waiting: {', '.join(one_shot)}")
        subprocess.run([*base, "up", "-d", *one_shot], check=True)
    print(f"compose-up-wait: waiting up to {args.timeout}s for {len(long_running)} services")
    return subprocess.run([*base, "up", "-d", "--wait", "--wait-timeout", str(args.timeout), *long_running]).returncode


if __name__ == "__main__":
    raise SystemExit(main())
