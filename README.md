# Databrig Skill Auditor

> **Review before you trust.** A local, read-only preflight check for Agent Skills.

**Version 0.1.0** · **40 reproducible tests passed on Linux / Python 3.12**

**An AI agent can load a skill in seconds. Understanding what actually changed should be just as easy.**

Skill Auditor inspects an individual `SKILL.md` and compares two versions without executing their instructions or scripts. Use it during code review, before installing a new skill, or before merging a change to an existing one.

[Español](README.es.md) · [Security and limitations](SECURITY.md) · [Rule reference](RULES.md)

## What makes it useful

- **Local inspection.** No remote model inference, API keys, telemetry, or network calls.
- **Explainable findings.** Stable rule IDs, severity and source line where known; source excerpts are not emitted.
- **English and Spanish review signals.** Identify selected phrases that deserve a human security review.
- **Version comparison.** Counts new and resolved static findings, not just raw text differences.
- **Portable output.** Versioned JSON and exit codes suitable for CI integration.

It **does not certify that a skill is safe**, nor test model behavior. It is a preflight layer, not a sandbox, permissions manager or substitute for the official [Agent Skills specification](https://agentskills.io/specification) and its validator.

## Quick start

Download or clone the project, then create an isolated Python environment.

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python skill_auditor.py scan examples/valid-review
python skill_auditor.py scan examples/needs-review --fail-on warning
```

Python 3.10+ and PyYAML 6 are required. Installing the dependency may require network access; the scanner itself does not use any network services. Tested with Python 3.12.16 and PyYAML 6.0.3 on Linux. No compatibility claim is made for untested systems.

## One comparison, one decision

```bash
python skill_auditor.py compare examples/valid-review examples/needs-review
```

Excerpt from the included synthetic negative demonstration:

| Rule | Severity | Why inspect it? |
| --- | --- | --- |
| NAME_FORMAT | error | Skill name violates naming convention |
| DESCRIPTION_SHORT | warning | Activation context may be unclear |
| REVIEW_TOOL_SCOPE | warning | Broad tool access may be excessive |
| LINK_MISSING | warning | A local reference is missing |
| REVIEW_OVERRIDE | warning | Possible instruction override |
| REVIEW_NO_CONFIRMATION | warning | Possible approval bypass |

The two demo folders are intentionally different skills for a simple comparison; for a real regression comparison, use two folders with the same skill name in different parent directories.

No scores are fabricated for model behavior. See actual machine-readable [scan output](demo/needs-review.json) and [comparison output](demo/comparison.json).

## Automation and exit codes

```bash
python skill_auditor.py scan path/to/my-skill --fail-on warning --compact
python -m unittest discover -s tests -v
```

- **0:** no findings at the configured failure threshold.
- **1:** an error finding, or any warning if `--fail-on warning` is selected.
- **2:** invalid command-line arguments (standard argparse behavior).

Input problems appear as errors; a successful exit code is not a security approval.

## Scope

Only the specified skill folder's `SKILL.md` is read. Relative Markdown links are checked for existence, not content. Executable bundles, installed dependencies, remote destinations, runtime instruction precedence and tool permissions are not audited. A real-model evaluation should be separate.

The heuristic patterns intentionally favor evidence for review rather than declaring malicious intent. Protective language, quotations and technical examples can trigger warnings. Obfuscation and languages beyond the implemented patterns can be missed. See the [rule reference](RULES.md).

## Contributing

Reproducible cases matter. Submit an issue with a **synthetic** skill, the observed result, the expected result and the scanner version. Do not include actual credentials, private instructions, customer files or confidential business data. Pull requests should include a regression test.

Built by Databrig, Chile. [databrig.cl](https://databrig.cl).

## License

Code and included documentation: [MIT](LICENSE). Databrig branding is not included in the software license.
