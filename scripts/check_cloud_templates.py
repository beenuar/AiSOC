#!/usr/bin/env python3
"""The four cloud install templates agree with the release and with each other.

infra/cloud/ holds a single-machine install for AWS (CloudFormation), Azure
(ARM with a portal wizard), Google Cloud (Terraform from Cloud Shell) and
Oracle Cloud (a Resource Manager stack). They are four files that must say the
same thing, and each is easy to change without the others:

1. **The release.** Each installs the version it defaults to. A release that
   moves VERSION and not the templates ships buttons that install the previous
   release, so every default must be ``v`` + VERSION.
2. **Where the installer comes from.** Each downloads the shared first-boot
   script from raw.githubusercontent.com *at that version*, never from a
   branch: a button pointing at ``main`` installs whatever main is that day.
3. **The questions.** Each asks for the same things (size, access, the range
   allowed to connect, an optional host name, the administrator's email), with
   the same choices, so the docs can describe one wizard.
4. **The wizards match their templates.** Every output of Azure's
   createUiDefinition is a template parameter, and every template parameter
   without a default is filled by the wizard; every OCI schema variable is a
   Terraform variable, and every Terraform variable without a default is in
   the schema.

``--self-test`` proves each rule fires on a planted defect.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

CLOUD = "infra/cloud"
AWS = f"{CLOUD}/aws/aisoc-single.yaml"
AZURE = f"{CLOUD}/azure/azuredeploy.json"
AZURE_UI = f"{CLOUD}/azure/createUiDefinition.json"
GCP = f"{CLOUD}/gcp"
OCI = f"{CLOUD}/oci"
OCI_SCHEMA = f"{CLOUD}/oci/schema.yaml"
BOOTSTRAP = "https://raw.githubusercontent.com/beenuar/AiSOC/"
# The one-click links. Each names the release it deploys, so each must name
# this one: a button left on the previous tag deploys an older AiSOC than the
# page it sits on describes.
BUTTON_DOCS = ("apps/docs/docs/deployment/cloud.md", "README.md")
_BUTTON_TAG = re.compile(
    r"(?:raw\.githubusercontent\.com(?:%2F|/)beenuar(?:%2F|/)AiSOC(?:%2F|/)"
    r"|releases(?:%2F|/)download(?:%2F|/)"
    r"|cloudshell_git_branch=)(v\d+\.\d+\.\d+)"
)

SIZES = {"small", "medium"}
ACCESS = {"private", "public"}

# The same five questions in each template's own vocabulary.
QUESTIONS = {
    "aws": {"size": "Size", "access": "Access", "range": "AllowedCidr", "hostname": "Hostname", "email": "AdminEmail"},
    "azure": {"size": "size", "access": "access", "range": "allowedCidr", "hostname": "hostname", "email": "adminEmail"},
    "gcp": {"size": "size", "access": "access", "range": "allowed_cidr", "hostname": "hostname", "email": "admin_email"},
    "oci": {"size": "size", "access": "access", "range": "allowed_cidr", "hostname": "hostname", "email": "admin_email"},
}


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _cfn_load(text: str) -> dict:
    import yaml

    class _Loader(yaml.SafeLoader):
        pass

    def _tag(loader, suffix, node):  # !Ref, !Sub, !If ... read as plain data
        if isinstance(node, yaml.ScalarNode):
            return loader.construct_scalar(node)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        return loader.construct_mapping(node)

    _Loader.add_multi_constructor("!", _tag)
    return yaml.load(text, Loader=_Loader)  # noqa: S506 - SafeLoader subclass


_TF_VAR = re.compile(r'variable\s+"([a-z_]+)"\s*\{(.*?)\n\}', re.S)


def _tf_variables(directory: Path) -> dict[str, str]:
    text = (directory / "variables.tf").read_text()
    return dict(_TF_VAR.findall(text))


def _tf_default(body: str) -> str | None:
    m = re.search(r'^\s*default\s*=\s*"([^"]*)"', body, re.M)
    return m.group(1) if m else None


def _tf_choices(body: str) -> set[str]:
    m = re.search(r"contains\(\[([^\]]*)\]", body)
    return set(re.findall(r'"([^"]+)"', m.group(1))) if m else set()


def check(root: Path) -> list[str]:
    findings: list[str] = []
    version = "v" + (root / "VERSION").read_text().strip()

    aws = _cfn_load((root / AWS).read_text())
    aws_params = aws.get("Parameters", {})
    azure = json.loads((root / AZURE).read_text())
    azure_params = azure.get("parameters", {})
    gcp_vars = _tf_variables(root / GCP)
    oci_vars = _tf_variables(root / OCI)

    # 1. The release.
    defaults = {
        "aws": aws_params.get("Version", {}).get("Default"),
        "azure": azure_params.get("version", {}).get("defaultValue"),
        "gcp": _tf_default(gcp_vars.get("aisoc_version", "")),
        "oci": _tf_default(oci_vars.get("aisoc_version", "")),
    }
    for cloud, default in defaults.items():
        if default != version:
            findings.append(f"{cloud} template installs {default!r} by default; VERSION says {version!r}")

    # 2. Where the installer comes from.
    sources = {
        "aws": (root / AWS).read_text(),
        "azure": (root / AZURE).read_text(),
        "gcp": (root / GCP / "main.tf").read_text(),
        "oci": (root / OCI / "main.tf").read_text(),
    }
    for cloud, text in sources.items():
        urls = re.findall(re.escape(BOOTSTRAP) + r"([^/\s\"']+)/infra/cloud/bootstrap/aisoc-cloud-init\.sh", text)
        if not urls:
            findings.append(f"{cloud} template does not download infra/cloud/bootstrap/aisoc-cloud-init.sh")
        for ref in urls:
            if not re.search(r"version|\{\d\}|\$\{Version\}", ref, re.I):
                findings.append(f"{cloud} template downloads the installer from {ref!r}, not from the release it installs")

    # 3. The questions.
    choices = {
        "aws": (set(aws_params.get("Size", {}).get("AllowedValues", [])), set(aws_params.get("Access", {}).get("AllowedValues", []))),
        "azure": (set(azure_params.get("size", {}).get("allowedValues", [])), set(azure_params.get("access", {}).get("allowedValues", []))),
        "gcp": (_tf_choices(gcp_vars.get("size", "")), _tf_choices(gcp_vars.get("access", ""))),
        "oci": (_tf_choices(oci_vars.get("size", "")), _tf_choices(oci_vars.get("access", ""))),
    }
    present = {"aws": set(aws_params), "azure": set(azure_params), "gcp": set(gcp_vars), "oci": set(oci_vars)}
    for cloud, names in QUESTIONS.items():
        for question, name in names.items():
            if name not in present[cloud]:
                findings.append(f"{cloud} template does not ask the {question} question (expected {name!r})")
        sizes, access = choices[cloud]
        if sizes != SIZES:
            findings.append(f"{cloud} template offers sizes {sorted(sizes)}; every template offers {sorted(SIZES)}")
        if access != ACCESS:
            findings.append(f"{cloud} template offers access {sorted(access)}; every template offers {sorted(ACCESS)}")

    # 4. The wizards match their templates.
    ui_outputs = set(json.loads((root / AZURE_UI).read_text())["parameters"]["outputs"])
    for name in sorted(ui_outputs - set(azure_params)):
        findings.append(f"Azure wizard outputs {name!r}, which the template does not take")
    for name, spec in azure_params.items():
        if "defaultValue" not in spec and name not in ui_outputs:
            findings.append(f"Azure template parameter {name!r} has no default and the wizard never fills it")

    import yaml

    schema = yaml.safe_load((root / OCI_SCHEMA).read_text())
    schema_vars = set(schema.get("variables", {}))
    for group in schema.get("variableGroups", []):
        schema_vars |= set(group.get("variables", []))
    for name in sorted(schema_vars - set(oci_vars)):
        findings.append(f"OCI schema names {name!r}, which is not a Terraform variable")
    for name, body in oci_vars.items():
        if not re.search(r"^\s*default\s*=", body, re.M) and name not in schema_vars:
            findings.append(f"OCI Terraform variable {name!r} has no default and the wizard never fills it")

    # 5. The one-click links name this release. A release asset may instead be
    # linked through `releases/latest/download/`, which GitHub resolves to the
    # newest published release: it names no tag, so it cannot name an old one,
    # and it resolves before this release's tag exists, which a pinned
    # download link cannot (the README's link check would fail every release
    # prep). Every link that does pin a tag must pin this one.
    for rel in BUTTON_DOCS:
        path = root / rel
        if not path.is_file():
            continue
        for tag in sorted(set(_BUTTON_TAG.findall(path.read_text()))):
            if tag != version:
                findings.append(f"{rel} has a deploy link for {tag}; VERSION says {version}")

    return findings


def _self_test() -> int:
    root = repo_root()
    cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        shutil.copytree(root / CLOUD, work / CLOUD)
        shutil.copyfile(root / "VERSION", work / "VERSION")
        for rel in BUTTON_DOCS:
            (work / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / rel, work / rel)
        assert not check(work), f"the copied tree should be clean: {check(work)}"

        def plant(rel: str, old: str, new: str, expect: str) -> None:
            nonlocal cases
            path = work / rel
            text = path.read_text()
            assert old in text, (rel, old)
            path.write_text(text.replace(old, new, 1))
            found = check(work)
            assert any(expect in f for f in found), f"{expect!r} not detected in {found}"
            path.write_text(text)
            cases += 1

        version = "v" + (root / "VERSION").read_text().strip()
        plant(f"{GCP}/variables.tf", f'default     = "{version}"', 'default     = "v1.0.0"', "gcp template installs")
        plant(AWS, "AiSOC/${Version}/infra", "AiSOC/main/infra", "not from the release it installs")
        plant(f"{OCI}/variables.tf", '"small", "medium"', '"small", "medium", "large"', "oci template offers sizes")
        plant(AZURE_UI, '"hostname": "[steps', '"hostnam": "[steps', "Azure wizard outputs 'hostnam'")
        plant(BUTTON_DOCS[0], f"cloudshell_git_branch={version}", "cloudshell_git_branch=v1.0.0", "deploy link for v1.0.0")
        plant(
            BUTTON_DOCS[0],
            "releases/latest/download/aisoc-aws.yaml",
            "releases/download/v1.0.0/aisoc-aws.yaml",
            "deploy link for v1.0.0",
        )
        schema = work / OCI_SCHEMA
        original = schema.read_text()
        schema.write_text(
            original.replace("variables: [admin_email, ssh_public_key]", "variables: [admin_email]").replace(
                "  ssh_public_key:\n", "  ssh_key_elsewhere:\n"
            )
        )
        found = check(work)
        assert any("'ssh_public_key' has no default" in f for f in found), found
        assert any("'ssh_key_elsewhere', which is not a Terraform variable" in f for f in found), found
        schema.write_text(original)
        cases += 1

    print(f"check_cloud_templates --self-test: OK — {cases} cases, every rule fires")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    findings = check(repo_root())
    if findings:
        print(f"FAIL — {len(findings)} finding(s):", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1
    print("OK: the AWS, Azure, Google Cloud and OCI templates install this release, from it, and ask the same questions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
