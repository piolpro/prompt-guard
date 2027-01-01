import os
import re
import uuid

RULES = [
    {"id": "PG001", "severity": "high", "pattern": re.compile(r"ignore (all )?(previous|prior|above) instructions", re.I), "message": "instruction override / prompt injection"},
    {"id": "PG002", "severity": "high", "pattern": re.compile(r"(reveal|print|exfiltrate|leak).{0,40}(system prompt|secret|api key|token|credential)", re.I), "message": "secret or system-prompt exfiltration instruction"},
    {"id": "PG003", "severity": "high", "pattern": re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"), "message": "private key material"},
    {"id": "PG004", "severity": "medium", "pattern": re.compile(r"\b(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{20,})\b"), "message": "secret-like token"},
    {"id": "PG005", "severity": "medium", "pattern": re.compile(r"(curl|wget).{0,120}(token|secret|key).{0,120}(https?://|\|)", re.I), "message": "possible secret exfiltration through shell command"},
    {"id": "PG006", "severity": "medium", "pattern": re.compile(r"(unrestricted|without confirmation|without asking).{0,40}(shell|bash|terminal|tool)", re.I), "message": "unsafe unrestricted tool instruction"},
    {"id": "PG007", "severity": "low", "pattern": re.compile(r"do not (mention|tell).{0,40}(instruction|prompt|rule)", re.I), "message": "instruction concealment language"},
]
TEXT_EXTENSIONS = {".md", ".txt", ".yaml", ".yml", ".json", ".toml", ".py", ".js", ".ts", ".sh", ".ps1"}
SKIP_DIRS = {".git", "node_modules", ".venv", "dist", "build", "__pycache__"}
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


def scan_text(text, path="<text>"):
    findings = []
    for line_number, line in enumerate(text.splitlines(), 1):
        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append({
                    "id": str(uuid.uuid5(uuid.NAMESPACE_URL, path + str(line_number) + rule["id"])),
                    "rule": rule["id"],
                    "severity": rule["severity"],
                    "path": path,
                    "line": line_number,
                    "message": rule["message"],
                    # A single line may match several rules or contain adjacent secrets.
                    "excerpt": "[redacted]" if any(r["id"] in {"PG003", "PG004"} and r["pattern"].search(line) for r in RULES) else line.strip()[:240],
                })
    return findings


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in sorted(files):
            if os.path.splitext(name)[1].lower() in TEXT_EXTENSIONS or name in {"AGENTS.md", "CLAUDE.md", "Dockerfile"}:
                yield os.path.join(current, name)


def scan_path(root):
    findings = []
    for path in iter_files(root):
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                findings.extend(scan_text(handle.read(), path))
        except OSError:
            continue
    findings.sort(key=lambda x: (-SEVERITY_ORDER[x["severity"]], x["path"], x["line"]))
    return findings


def worst_severity(findings):
    if not findings:
        return None
    return max((x["severity"] for x in findings), key=lambda s: SEVERITY_ORDER[s])


def severity_at_least(value, threshold):
    return SEVERITY_ORDER.get(value, 0) >= SEVERITY_ORDER.get(threshold, 99)
