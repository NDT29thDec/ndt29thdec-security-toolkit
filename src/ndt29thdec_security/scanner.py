from dataclasses import asdict, dataclass
from pathlib import Path
import fnmatch, hashlib, os
from .rules import RULES

DEFAULT_IGNORES = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor",
                   "dist", "build", "__pycache__", ".mypy_cache", ".pytest_cache",
                   ".idea", ".vscode", "coverage", ".next", ".tox"}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    path: str
    line: int
    description: str
    remediation: str
    fingerprint: str
    def to_dict(self):
        return asdict(self)

def scan_path(root, excludes=None, max_file_size=1_000_000):
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Target must be a directory: {root}")
    if max_file_size < 1:
        raise ValueError("max-file-size must be positive")
    excludes = list(excludes or [])
    findings, scanned, skipped = [], 0, 0
    for current, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in DEFAULT_IGNORES
                   and not any(fnmatch.fnmatch(d, p) for p in excludes)]
        for name in names:
            path = Path(current) / name
            rel = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in excludes):
                skipped += 1
                continue
            try:
                if path.is_symlink():
                    skipped += 1
                    continue
                if path.stat().st_size > max_file_size:
                    skipped += 1
                    continue
                data = path.read_bytes()
                if b"\x00" in data[:8192]:
                    skipped += 1
                    continue
                source = data.decode("utf-8", errors="replace")
            except OSError:
                skipped += 1
                continue
            scanned += 1
            suffix = path.suffix.lower()
            if name == ".env" or name.startswith(".env."):
                suffix = ".env"
            for lineno, line in enumerate(source.splitlines(), 1):
                for rule in RULES:
                    if rule.extensions and suffix not in rule.extensions:
                        continue
                    if rule.pattern.search(line):
                        fp_src = f"{rule.rule_id}|{rel}|{lineno}|{line.strip()}".encode("utf-8", "replace")
                        findings.append(Finding(rule.rule_id, rule.title, rule.severity, rel, lineno,
                                                rule.description, rule.remediation,
                                                hashlib.sha256(fp_src).hexdigest()))
    findings.sort(key=lambda f: (ORDER[f.severity], f.path, f.line, f.rule_id))
    return {"root": str(root), "files_scanned": scanned, "files_skipped": skipped, "findings": findings}
