from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from .patterns import BLOCKED_FILES, GENERIC, PATTERNS, PLACEHOLDERS, SAFE_FILES

ALLOW_MARK = re.compile(r"secret-guard:\s*allow|pragma:\s*allowlist secret|gitleaks:allow", re.I)
ENTROPY_CANDIDATE = re.compile(r"""['"]([A-Za-z0-9+/=_\-]{32,})['"]""")
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".whl", ".exe", ".dll",
            ".so", ".dylib", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".lock", ".min.js", ".svg"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}


@dataclass
class Finding:
    rule: str
    description: str
    file: str
    line: int
    secret: str
    commit: str = ""

    @property
    def fingerprint(self) -> str:
        # file + rule + secret hash: survives the line moving, changes if the secret changes
        h = hashlib.sha256(self.secret.encode()).hexdigest()[:16]
        return f"{self.file}:{self.rule}:{h}"

    @property
    def redacted(self) -> str:
        s = self.secret
        if len(s) <= 8:
            return "*" * len(s)
        return s[:4] + "*" * min(12, len(s) - 6) + s[-2:]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["secret"] = self.redacted
        d["fingerprint"] = self.fingerprint
        return d


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def looks_random(s: str) -> bool:
    if PLACEHOLDERS.match(s):
        return False
    classes = sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    return shannon(s) >= 3.3 and classes >= 2


class Config:
    def __init__(self, root: Path, entropy: bool = True, baseline: set[str] | None = None):
        self.root = root
        self.entropy = entropy
        self.baseline = baseline or set()
        self.ignore: list[str] = []
        ign = root / ".secretguardignore"
        if ign.exists():
            self.ignore = [l.strip() for l in ign.read_text().splitlines() if l.strip() and not l.startswith("#")]

    def ignored(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(os.path.basename(path), p) for p in self.ignore)


def blocked_filename(path: str) -> bool:
    name = os.path.basename(path)
    if any(fnmatch.fnmatch(name, p) for p in SAFE_FILES):
        return False
    return any(fnmatch.fnmatch(name, p) for p in BLOCKED_FILES)


def scan_line(line: str, path: str, n: int, cfg: Config) -> list[Finding]:
    if ALLOW_MARK.search(line):
        return []
    out = []
    taken: set[str] = set()
    for pid, desc, rx in PATTERNS:
        for m in rx.finditer(line):
            secret = m.group(m.lastindex or 0)
            if pid in GENERIC and not looks_random(secret):
                continue
            if any(secret in t or t in secret for t in taken):
                continue   # a specific rule already caught it
            taken.add(secret)
            out.append(Finding(pid, desc, path, n, secret))
    if cfg.entropy:
        for m in ENTROPY_CANDIDATE.finditer(line):
            s = m.group(1)
            if any(s in t or t in s for t in taken):
                continue
            # hex hashes (sha1/sha256 in lockfiles, commit ids) are low risk, base64 with high entropy is not
            if re.fullmatch(r"[a-f0-9]+", s) or shannon(s) < 4.5 or not looks_random(s):
                continue
            out.append(Finding("high-entropy", "High-entropy string", path, n, s))
    return [f for f in out if f.fingerprint not in cfg.baseline]


def scan_text(text: str, path: str, cfg: Config, lines: list[int] | None = None) -> list[Finding]:
    out = []
    wanted = set(lines) if lines is not None else None
    for n, line in enumerate(text.split("\n"), 1):
        if wanted is not None and n not in wanted:
            continue
        if len(line) > 4000:
            continue
        out += scan_line(line, path, n, cfg)
    return out


def _skip_path(rel: str) -> bool:
    lower = rel.lower()
    return any(lower.endswith(e) for e in SKIP_EXT)


def git_files(folder: Path) -> list[Path] | None:
    """Files that are or could be committed. None outside of a git repo."""
    try:
        out = git(["ls-files", "-z", "--cached", "--others", "--exclude-standard"], folder)
    except (RuntimeError, OSError):
        return None
    return [folder / n for n in dict.fromkeys(out.split("\0")) if n]


def scan_files(paths: list[str], cfg: Config, all_files: bool = False) -> tuple[list[Finding], list[str]]:
    findings, blocked = [], []
    files = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            listed = None if all_files else git_files(pp)
            if listed is not None:
                files += [f for f in listed if f.is_file() and not SKIP_DIRS & set(f.relative_to(pp).parts[:-1])]
                continue
            for d, dirs, names in os.walk(pp):
                dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
                files += [Path(d) / n for n in names]
        elif pp.exists():
            files.append(pp)
    for f in sorted(files):
        rel = os.path.relpath(f, cfg.root) if f.is_absolute() or str(f).startswith(str(cfg.root)) else str(f)
        if cfg.ignored(rel):
            continue
        if blocked_filename(rel):
            blocked.append(rel)
        if _skip_path(rel):
            continue
        try:
            if f.stat().st_size > 1_000_000:
                continue
            data = f.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:4096]:
            continue
        findings += scan_text(data.decode("utf-8", "replace"), rel, cfg)
    return findings, blocked


def git(args: list[str], cwd: Path) -> str:
    r = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=cwd, capture_output=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or f"git {' '.join(args)} failed")
    return r.stdout


HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


DIFF = ["--no-color", "-U0", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/"]


def parse_diff(diff: str, cfg: Config, commit: str = "") -> tuple[list[Finding], list[str]]:
    """Only added lines are scanned, so old secrets already in the file do not block new commits."""
    findings, blocked = [], []
    path, line_no, old_left, new_left = None, 0, 0, 0

    def check_name(name: str) -> None:
        if not cfg.ignored(name) and blocked_filename(name) and name not in blocked:
            blocked.append(name)

    for raw in diff.split("\n"):
        # inside a hunk every line is content, also one that looks like a header ("+++ b/x")
        if old_left > 0 or new_left > 0:
            if raw.startswith("+"):
                new_left -= 1
                if path and not cfg.ignored(path) and not _skip_path(path):
                    for f in scan_line(raw[1:], path, line_no, cfg):
                        f.commit = commit
                        findings.append(f)
                line_no += 1
            elif raw.startswith("-"):
                old_left -= 1
            elif raw.startswith(" "):
                old_left -= 1
                new_left -= 1
                line_no += 1
            continue
        m = HUNK.match(raw)
        if m:
            old_left, line_no = int(m.group(1) or 1), int(m.group(2))
            new_left = int(m.group(3) or 1)
        elif raw.startswith("+++ "):
            target = raw[4:].rstrip("\t")
            path = None if target == "/dev/null" else target[2:]
            if path:
                check_name(path)
        elif raw.startswith("commit ") and len(raw) >= 47:
            commit = raw[7:47]
        elif raw.startswith("Binary files ") and raw.endswith(" differ"):
            # key stores (.p12, .jks) are binary and have no "+++" line
            name = raw[:-7].rpartition(" and ")[2]
            if name.startswith("b/"):
                check_name(name[2:])
        elif raw.startswith("rename to "):
            check_name(raw[10:])
    return findings, blocked


def scan_staged(cfg: Config) -> tuple[list[Finding], list[str]]:
    findings, blocked = parse_diff(git(["diff", "--cached", "--diff-filter=ACMRT", *DIFF], cfg.root), cfg)
    # empty files are in no diff output
    for name in git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACRT"], cfg.root).split("\0"):
        if name and name not in blocked and not cfg.ignored(name) and blocked_filename(name):
            blocked.append(name)
    return findings, blocked


def scan_history(cfg: Config, rev: str = "--all", max_count: int | None = None) -> tuple[list[Finding], list[str]]:
    args = ["log", "-p", "--format=commit %H", *DIFF]
    if max_count:
        args.append(f"--max-count={max_count}")
    args.append(rev)
    return parse_diff(git(args, cfg.root), cfg)


def load_baseline(path: Path) -> set[str]:
    if not path.exists():
        return set()
    data = json.loads(path.read_text())
    return {r["fingerprint"] for r in data.get("results", [])}


def write_baseline(path: Path, findings: list[Finding]) -> None:
    path.write_text(json.dumps({"version": 1, "results": [
        {"fingerprint": f.fingerprint, "rule": f.rule, "file": f.file} for f in findings]}, indent=2) + "\n")
