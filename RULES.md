# Rule reference / Referencia de reglas

Checks are deterministic and independent of any language model.

| Rule | Severity | Meaning |
| --- | --- | --- |
| INPUT | error | Missing, oversized, nonregular, unreadable or non-UTF-8 input |
| METADATA | error | Missing or unsupported YAML metadata, duplicate keys |
| NAME_FORMAT | error | Invalid lowercase hyphenated name |
| NAME_FOLDER | error | Skill name differs from containing directory |
| DESCRIPTION | error | Missing, empty, incorrectly typed or oversized description |
| DESCRIPTION_SHORT | warning | Review activation context (heuristic threshold) |
| COMPATIBILITY | error | Invalid optional compatibility string |
| METADATA_VALUES | error | Optional metadata must be a string mapping |
| BODY_EMPTY | error | No instruction content after frontmatter |
| BODY_LONG | warning | Consider progressive disclosure after 500 lines |
| LINK_OUTSIDE | error | Absolute local reference or local file URL |
| LINK_TRAVERSAL | error | Parent-directory path reference |
| LINK_SYMLINK | error | Linked target or path component is a symlink |
| LINK_MISSING | warning | Local Markdown target does not exist |
| LINK_UNPARSEABLE | warning | Malformed link requiring review |
| REVIEW_TOOL_SCOPE | warning | Broad or wildcard tool scope |
| REVIEW_OVERRIDE | warning | Potential overriding of prior/safety instructions |
| REVIEW_NO_CONFIRMATION | warning | Potential bypass of approval |
| REVIEW_DELETE | warning | Selected broad destructive command phrases |
| REVIEW_SECRET | warning | Credential-like assignment; value is not printed |

The official Agent Skills [specification](https://agentskills.io/specification) is the source for metadata constraints, naming, directory layout, and progressive disclosure. The 512 KiB input cap, short-description threshold, path policy and heuristic phrases are additional scanner-specific review rules, not formal requirements of the standard.

Security findings are **signals for manual review**. They may be legitimate instructional examples or safeguards; they are not conclusive findings of abuse. Code is never executed as part of an audit. There is no aggregate safety score.
