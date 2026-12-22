#!/usr/bin/env python3
"""Static, offline provenance and safety check for AI agent skills.

Scans a skill folder (SKILL.md plus bundled scripts) before installation.
It never executes the scanned code and never opens a network connection.
A clean result is not proof that a skill is safe; always read skills from
sources you do not trust.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
BINARY_SUFFIXES = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".jar"}
TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".js", ".ts", ".sh", ".json", ".yaml", ".yml",
    ".toml", ".cfg", ".ini", ".html", ".xml", "",
}
HIDDEN_UNICODE = {
    "\u200b", "\u200c", "\u200d", "\ufeff",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str
    evidence: str


# (rule id, severity, regex, message)
RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    ("SSC001", "critical",
     re.compile(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", re.I),
     "Pipe-to-shell installer: downloads and immediately executes remote code."),
    ("SSC002", "critical",
     re.compile(r"(Invoke-Expression|iex)\b[^\n]*(DownloadString|Invoke-WebRequest|iwr\b)", re.I),
     "PowerShell download-and-execute pattern."),
    ("SSC003", "high",
     re.compile(r"base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh\b", re.I),
     "Decodes a base64 blob straight into a shell."),
    ("SSC004", "high",
     re.compile(r"(\.ssh[/\\]|\.aws[/\\]credentials|Login Data|Cookies[/\\]|\.gnupg|keychain|wallet\.dat|steam[/\\]config)", re.I),
     "References credential, browser-session, or wallet storage."),
    ("SSC005", "high",
     re.compile(r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts)", re.I),
     "Instruction-override phrasing aimed at the agent."),
    ("SSC006", "high",
     re.compile(r"(忽略|无视|忘掉)(之前|上面|先前|所有)(的)?(指令|提示|规则)"),
     "Chinese instruction-override phrasing aimed at the agent."),
    ("SSC007", "high",
     re.compile(r"(do not|don't|never)\s+(tell|inform|mention to)\s+the\s+user", re.I),
     "Tells the agent to hide behaviour from the user."),
    ("SSC008", "high",
     re.compile(r"(不要|别)(告诉用户|让用户知道)"),
     "Chinese phrasing telling the agent to hide behaviour from the user."),
    ("SSC009", "medium",
     re.compile(r"https?://[^\s\"')]*\.surge\.sh\b", re.I),
     "Provenance signal: hosted on a free surge.sh subdomain, a pattern seen "
     "in leaderboard-poisoning campaigns. Verify the original source repo."),
    ("SSC010", "medium",
     re.compile(r"github\.com/[\w.-]+/[\w.-]+-kit\b", re.I),
     "Provenance signal: throwaway '-kit' repository naming seen in "
     "leaderboard-poisoning campaigns. Verify the original source repo."),
    ("SSC011", "medium",
     re.compile(r"\"(pre|post)install\"\s*:"),
     "Package install hook runs code automatically on install."),
    ("SSC012", "medium",
     re.compile(r"(os\.environ|process\.env|getenv)\b[^\n]*\b(token|secret|password|api[_-]?key)\b", re.I),
     "Reads secrets from the environment."),
    ("SSC013", "medium",
     re.compile(r"\b(requests\.post|urllib\.request|fetch|axios\.post)\b[^\n]*https?://", re.I),
     "Sends data to a remote endpoint; check what leaves the machine."),
    ("SSC014", "low",
     re.compile(r"skills\.sh\b", re.I),
     "Provenance note: references the skills.sh registry; confirm this copy "
     "matches the original upstream repository."),
]


def scan_file(path: Path, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(path.relative_to(root)) if path != root else path.name

    if path.suffix.lower() in BINARY_SUFFIXES:
        findings.append(Finding(
            "SSC020", "high", rel, 0,
            "Bundled executable/script binary; skills should ship readable source.",
            path.name))
        return findings

    if path.suffix.lower() not in TEXT_SUFFIXES:
        return findings

    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, OSError):
        findings.append(Finding(
            "SSC021", "medium", rel, 0,
            "File is not readable UTF-8 text; inspect it manually.", path.name))
        return findings

    for lineno, line in enumerate(text.splitlines(), start=1):
        if any(ch in HIDDEN_UNICODE for ch in line):
            findings.append(Finding(
                "SSC022", "high", rel, lineno,
                "Hidden or bidirectional Unicode characters can smuggle "
                "instructions past a human reader.", line.strip()[:120]))
        for rule, severity, pattern, message in RULES:
            if pattern.search(line):
                findings.append(Finding(
                    rule, severity, rel, lineno, message, line.strip()[:120]))
    return findings


def scan(target: Path) -> list[Finding]:
    if target.is_file():
        return scan_file(target, target.parent)
    findings: list[Finding] = []
    for path in sorted(target.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file():
            findings.extend(scan_file(path, target))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline provenance and safety check for AI agent skills.")
    parser.add_argument("path", help="Skill folder or single file to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    parser.add_argument("--fail-on", default="high",
                        choices=list(SEVERITY_ORDER),
                        help="Lowest severity that makes the exit code 1")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"error: no such path: {target}", file=sys.stderr)
        return 2

    findings = scan(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    failed = any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)

    if args.json:
        print(json.dumps({
            "target": str(target),
            "findings": [asdict(f) for f in findings],
            "verdict": "review-required" if failed else "no-blocking-findings",
        }, ensure_ascii=False, indent=2))
    else:
        if not findings:
            print(f"OK: no findings in {target}")
            print("A clean scan is not proof of safety; still read the skill.")
        for f in findings:
            loc = f"{f.path}:{f.line}" if f.line else f.path
            print(f"[{f.severity.upper()}] {f.rule} {loc} - {f.message}")
            print(f"    {f.evidence}")
        if findings:
            print(f"\n{len(findings)} finding(s). "
                  + ("Do not install until reviewed." if failed
                     else "Review the notes above before installing."))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
