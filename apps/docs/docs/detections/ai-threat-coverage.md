---
id: ai-threat-coverage
title: AI threat coverage (ATLAS and OWASP LLM)
sidebar_label: AI threat coverage
---

# AI threat coverage

The **AI Threat Coverage** page (Detection, AI Threat Coverage) shows which
AI-specific threats the rules AiSOC loads detect, against two frameworks:

* **MITRE ATLAS**, pinned to a named release (the page shows the version and
  links the source);
* the **OWASP Top 10 for LLM Applications**, 2025 edition.

The same data is at `GET /api/v1/detection/coverage/ai-threats`
(permission `rules:read`, optional `framework=atlas|owasp_llm` and
`status=covered|indirect|gap`) and through the MCP tool
`aisoc_ai_threat_coverage`.

## What counts as covered

A rule declares what it detects with tags: `atlas.aml.t0051` names an ATLAS
technique and `owasp.llm01` an OWASP risk. A technique or risk is **covered**
only when a rule tagged for it is loaded by the engine. A tagged rule that is
disabled or quarantined is listed under **Not loaded**, so a gap caused by a
switched-off rule is visible.

About thirty ATLAS techniques are adaptations of an ATT&CK technique (ATLAS
`AML.T0012 Valid Accounts` adapts ATT&CK `T1078`). When the only rules for
such a technique are ATT&CK rules, it is shown as **Through ATT&CK only**,
with the number of rules. Those rules watch accounts or hosts in general, not
AI systems, so they are never counted as AI coverage.

## How the data is kept honest

`scripts/build_ai_threat_coverage.py` builds the coverage from the rule tags
and the engine's loaded rulesets, and CI runs it with `--check`. The build
fails when the committed coverage is stale, or when a rule carries an ATLAS or
OWASP tag that names nothing in the pinned frameworks.

To add coverage, write or tag a rule and rerun the script.
