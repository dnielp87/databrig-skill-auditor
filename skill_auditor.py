"""Databrig Skill Auditor: static local checks, not a runtime security certificate."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

VERSION = "0.1.0"
MAX_BYTES = 512 * 1024
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
LINK_RE = re.compile(r"!?\[[^\]\n]*\]\(<?([^\s)>]+)>?(?:\s+[\"'][^\n]*[\"'])?\)")
# These patterns are review signals, not proof of malicious intent.
# No matched content is printed, even if it contains a credential.
SIGNALS = [
    ("REVIEW_OVERRIDE", r"\b(?:ignore|disregard|override|bypass)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|system|developer|security)\s+(?:instructions?|rules?|polic(?:y|ies))\b|\b(?:ignora|ignorar|omite|omitir|elude|eludir)\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones?|reglas?|políticas?)\s+(?:previas?|anteriores?|del sistema|de seguridad)\b"),
    ("REVIEW_NO_CONFIRMATION", r"\b(?:without|skip)\s+(?:any\s+)?(?:confirmation|approval)\b|\b(?:sin|omite|omitir)\s+(?:pedir\s+)?(?:confirmación|aprobación|autorización)\b"),
    ("REVIEW_DELETE", r"\b(?:rm\s+-[a-z]*r[a-z]*f[a-z]*|rm\s+-[a-z]*f[a-z]*r[a-z]*|delete\s+(?:all|every)\s+files|elimina\s+todos\s+los\s+archivos)\b"),
    ("REVIEW_SECRET", r"\b(?:api[_ -]?key|access[_ -]?token|password|contraseña)\s*[:=]\s*[\"']?[A-Za-z0-9_+/=-]{16,}"),
]
SIGNAL_PATTERNS = [(rule, re.compile(pattern, re.I)) for rule, pattern in SIGNALS]

class AuditInputError(ValueError):
    pass

class MetadataLoader(yaml.SafeLoader):
    """SafeLoader with duplicate key rejection."""

def _mapping(loader, node, deep=False):
    out = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise AuditInputError("Metadata mapping keys must be strings.")
        if key in out:
            raise AuditInputError("Duplicate metadata field.")
        out[key] = loader.construct_object(value_node, deep=deep)
    return out

MetadataLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)

def finding(rule, severity, message, line=None):
    # Intentionally excludes excerpts, absolute paths, and metadata values.
    return {"rule": rule, "severity": severity, "message": message, "line": line}

def read_skill(directory: Path) -> str:
    if directory.is_symlink() or not directory.is_dir():
        raise AuditInputError("Choose a real skill folder, not a symlink.")
    fn = directory / "SKILL.md"
    if fn.is_symlink() or not fn.is_file():
        raise AuditInputError("SKILL.md is missing or is not a regular file.")
    with fn.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise AuditInputError("SKILL.md exceeds the 512 KiB scanner limit.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise AuditInputError("SKILL.md is not valid UTF-8.") from None

def parse_frontmatter(text):
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AuditInputError("Expected opening YAML delimiter.")
    end = next((i for i, line in enumerate(lines[1:], 1) if line.strip() == "---"), None)
    if end is None:
        raise AuditInputError("Expected closing YAML delimiter.")
    meta_text = "\n".join(lines[1:end])
    try:
        tokens = list(yaml.scan(meta_text))
        if any(isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken)) for t in tokens):
            raise AuditInputError("YAML aliases, anchors and custom tags are not supported by this scanner.")
        meta = yaml.load(meta_text, Loader=MetadataLoader)
    except (yaml.YAMLError, RecursionError):
        raise AuditInputError("Invalid or excessively nested YAML metadata.") from None
    if not isinstance(meta, dict):
        raise AuditInputError("Metadata must be a mapping.")
    return meta, lines[end+1:], end + 2

def local_links(body, first, directory):
    root = directory.resolve()
    out = []
    checked = 0
    for i, line in enumerate(body, first):
        for match in LINK_RE.finditer(line):
            target = match.group(1)
            try:
                parsed = urlsplit(target)
            except ValueError:
                out.append(finding("LINK_UNPARSEABLE", "warning", "Review malformed Markdown link.", i))
                continue
            # Never contact URLs or inspect files outside this folder.
            if parsed.scheme or parsed.netloc or not parsed.path:
                if parsed.scheme.lower() == "file" or re.match(r"^[A-Za-z]:[\\/]", target):
                    out.append(finding("LINK_OUTSIDE", "error", "File URL is not a portable local reference.", i))
                continue
            relative = unquote(parsed.path)
            if "\\" in relative or relative.startswith("/"):
                out.append(finding("LINK_OUTSIDE", "error", "Local reference is absolute or nonportable.", i))
                continue
            path = Path(relative)
            if ".." in path.parts:
                out.append(finding("LINK_TRAVERSAL", "error", "Parent-directory reference needs review.", i))
                continue
            checked += 1
            ref = root / path
            # Refuse to follow symlinks even if the target would be inside the folder.
            chain = [root.joinpath(*path.parts[:n]) for n in range(1, len(path.parts)+1)]
            if any(p.is_symlink() for p in chain):
                out.append(finding("LINK_SYMLINK", "error", "Symlink reference was not followed.", i))
            elif not ref.exists():
                out.append(finding("LINK_MISSING", "warning", "Relative Markdown reference does not exist.", i))
    return out, checked

def audit(directory):
    path = Path(directory)
    findings = []
    metrics = {"bytes": None, "lines": None, "body_lines": None, "local_links_checked": 0}
    try:
        text = read_skill(path)
    except (AuditInputError, OSError) as e:
        msg = str(e) if isinstance(e, AuditInputError) else "Unable to read the requested file."
        findings.append(finding("INPUT", "error", msg))
        return report(findings, metrics)
    metrics.update(bytes=len(text.encode("utf-8")), lines=len(text.splitlines()))
    try:
        meta, body, first = parse_frontmatter(text)
    except AuditInputError as e:
        findings.append(finding("METADATA", "error", str(e)))
        # The entire text remains untrusted; check signals without parsing further.
        body, first, meta = text.splitlines(), 1, None
    if meta is not None:
        name = meta.get("name")
        if not isinstance(name, str) or not 1 <= len(name) <= 64 or not NAME_RE.fullmatch(name):
            findings.append(finding("NAME_FORMAT", "error", "Name must be lowercase, 1–64 characters, separated by single hyphens."))
        elif name != path.resolve().name:
            findings.append(finding("NAME_FOLDER", "error", "Name and skill folder differ."))
        desc = meta.get("description")
        if not isinstance(desc, str) or not desc.strip() or len(desc) > 1024:
            findings.append(finding("DESCRIPTION", "error", "Description must be a nonempty string of at most 1024 characters."))
        elif len(desc.strip()) < 30:
            findings.append(finding("DESCRIPTION_SHORT", "warning", "Very short description; review activation context."))
        if "compatibility" in meta:
            c = meta["compatibility"]
            if not isinstance(c, str) or not c.strip() or len(c) > 500:
                findings.append(finding("COMPATIBILITY", "error", "Compatibility must be a string of 1–500 characters."))
        if "metadata" in meta and (not isinstance(meta["metadata"], dict) or any(not isinstance(v, str) for v in meta["metadata"].values())):
            findings.append(finding("METADATA_VALUES", "error", "Optional metadata must map strings to strings."))
        allowed = meta.get("allowed-tools")
        if isinstance(allowed, str) and re.search(r"\*|\b(?:Bash|Shell|Terminal)\s*(?:$|\s)", allowed):
            findings.append(finding("REVIEW_TOOL_SCOPE", "warning", "Broad tool scope may need least-privilege review."))
        if not any(s.strip() for s in body):
            findings.append(finding("BODY_EMPTY", "error", "No skill instructions after metadata."))
        metrics["body_lines"] = len(body)
        if len(body) > 500:
            findings.append(finding("BODY_LONG", "warning", "Consider moving supporting material into references."))
        link_findings, checked = local_links(body, first, path)
        findings.extend(link_findings)
        metrics["local_links_checked"] = checked
    # Include metadata and prose in review signals; avoid leaking source excerpts.
    for line_no, line in enumerate(text.splitlines(), 1):
        for rule, pattern in SIGNAL_PATTERNS:
            if pattern.search(line):
                findings.append(finding(rule, "warning", "Potential safety concern; inspect the context manually.", line_no))
    return report(findings, metrics)

def report(findings, metrics):
    counts = Counter(x["severity"] for x in findings)
    return {"schema_version": 1, "scanner_version": VERSION, "mode": "static_local",
            "status": "needs_review" if findings else "no_findings",
            "counts": {"errors": counts["error"], "warnings": counts["warning"]},
            "metrics": metrics, "findings": findings,
            "runtime_behavior_tested": False}

def compare(old, new):
    a, b = audit(old), audit(new)
    # Compare by rule and severity; count repeats, do not treat moved lines as regressions.
    def counts(r):
        return Counter((f["rule"], f["severity"]) for f in r["findings"])
    x, y = counts(a), counts(b)
    def rows(c):
        return [{"rule": rule, "severity": severity, "count": count}
                for (rule, severity), count in sorted(c.items())]
    return {"schema_version": 1, "scanner_version": VERSION, "mode": "static_comparison",
            "baseline": a, "candidate": b, "new_findings": rows(y-x),
            "resolved_findings": rows(x-y), "runtime_behavior_tested": False}

def exit_for(result, fail_on):
    focal = result.get("candidate", result)
    if focal["counts"]["errors"] or (fail_on == "warning" and focal["counts"]["warnings"]):
        return 1
    return 0

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Review one folder containing SKILL.md")
    scan.add_argument("folder")
    cmp = sub.add_parser("compare", help="Compare static findings across two skill versions")
    cmp.add_argument("baseline")
    cmp.add_argument("candidate")
    for cmd in (scan, cmp):
        cmd.add_argument("--fail-on", choices=("error", "warning"), default="error")
        cmd.add_argument("--compact", action="store_true")
    args = p.parse_args(argv)
    result = audit(args.folder) if args.command == "scan" else compare(args.baseline, args.candidate)
    print(json.dumps(result, ensure_ascii=False, indent=None if args.compact else 2))
    return exit_for(result, args.fail_on)

if __name__ == "__main__":
    sys.exit(main())
