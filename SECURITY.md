# Security scope

The scanner is designed to inspect text without invoking instructions, running skill scripts, fetching URLs or sending input to a model. It uses bounded input and a safe YAML loader; aliases, anchors and custom tags are rejected, as are duplicate metadata keys. Symlinked SKILL.md and local link targets are not followed. Findings contain rule IDs, fixed messages and line numbers, not source excerpts.

This is defense in depth, **not security isolation**. Run software in an appropriate environment, review dependency security before installation, and never treat static analysis as proof of safety. The tool reads your chosen local SKILL.md; do not use it on files you are not authorized to access. It is not a credential scanner, virus detector, prompt-injection classifier or model benchmark. It does not inspect command execution, file contents referenced by links, network behavior or effective permissions.

Potential issues can be reported with a minimal synthetic reproduction. Avoid posting actual secrets, private skill files, or customer data. For sensitive security reports, use a private message to contacto@databrig.cl rather than a public issue. No response-time guarantee is made.

## Limitations / Limitaciones
The rules cover a bounded subset of the Agent Skills format plus heuristic signals. Markdown link parsing is intentionally limited; escaped or multiline links may be missed. Local references through symlinks are rejected. YAML anchors, aliases and custom tags are unsupported. English and Spanish pattern matching cannot reliably distinguish quoted, educational, protective and harmful intent. The scanner does not claim recall or precision metrics.
