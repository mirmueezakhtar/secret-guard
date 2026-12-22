from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

from . import __version__
from .patterns import PATTERNS
from .scanner import Config, git, load_baseline, scan_files, scan_history, scan_staged, write_baseline

HOOK = """#!/bin/sh
# installed by secret-guard
exec secret-guard staged
"""

RED, YEL, DIM, OFF = "\033[31m", "\033[33m", "\033[2m", "\033[0m"


def color(on: bool):
    return (lambda c, s: f"{c}{s}{OFF}") if on else (lambda c, s: s)


def report(findings, blocked, fmt: str, use_color: bool) -> str:
    if fmt == "json":
        return json.dumps({"findings": [f.to_dict() for f in findings], "blocked_files": blocked}, indent=2)
    if fmt == "sarif":
        rules = sorted({f.rule for f in findings} | ({"blocked-file"} if blocked else set()))
        results = [{"ruleId": f.rule, "level": "error", "message": {"text": f"{f.description}: {f.redacted}"},
                    "partialFingerprints": {"secretGuard/v1": f.fingerprint},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": max(1, f.line)}}}]}
                   for f in findings]
        results += [{"ruleId": "blocked-file", "level": "error", "message": {"text": f"{b} should not be committed"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": b}}}]} for b in blocked]
        return json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                           "runs": [{"tool": {"driver": {"name": "secret-guard", "version": __version__,
                                                         "rules": [{"id": r} for r in rules]}}, "results": results}]}, indent=2)
    c = color(use_color)
    lines = []
    for b in blocked:
        lines.append(c(RED, "BLOCKED FILE ") + f"{b}  (secrets file, add it to .gitignore)")
    for f in findings:
        where = f"{f.file}:{f.line}" + (f"  {c(DIM, f.commit[:10])}" if f.commit else "")
        lines.append(c(RED, "SECRET ") + f"{where}  {f.description}  {c(YEL, f.redacted)}")
    if lines:
        lines.append("")
        lines.append(f"{len(findings)} secret(s), {len(blocked)} blocked file(s).")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="secret-guard", description="Stop secrets and .env files from being committed.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--no-entropy", action="store_true", help="only use provider patterns")
    p.add_argument("--baseline", default=".secret-guard-baseline.json", help="known findings to ignore")
    p.add_argument("--no-color", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("staged", help="scan staged changes (what the pre-commit hook runs)")
    s = sub.add_parser("scan", help="scan files or folders")
    s.add_argument("paths", nargs="*", default=["."])
    s.add_argument("--all-files", action="store_true", help="also look at files that git ignores")
    h = sub.add_parser("history", help="scan git history")
    h.add_argument("--rev", default="--all", help="revision range, default all branches")
    h.add_argument("--max-count", type=int)
    b = sub.add_parser("baseline", help="record current findings so only new ones fail")
    b.add_argument("paths", nargs="*", default=["."])
    sub.add_parser("install-hook", help="install as .git/hooks/pre-commit")
    sub.add_parser("rules", help="list detection rules")
    args = p.parse_args(argv)

    root = Path.cwd()
    if args.command in ("staged", "history"):
        try:
            root = Path(git(["rev-parse", "--show-toplevel"], root).strip())  # diff paths start there
        except RuntimeError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    if args.command == "rules":
        for pid, desc, _ in PATTERNS:
            print(f"{pid:28} {desc}")
        print(f"\n{len(PATTERNS)} rules + entropy check")
        return 0

    if args.command == "install-hook":
        try:
            hooks = Path(git(["rev-parse", "--git-path", "hooks"], root).strip())
        except RuntimeError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        hooks.mkdir(parents=True, exist_ok=True)
        hook = hooks / "pre-commit"
        if hook.exists() and "secret-guard" not in hook.read_text():
            print(f"error: {hook} already exists. Add 'secret-guard staged' to it yourself, or use pre-commit.", file=sys.stderr)
            return 1
        hook.write_text(HOOK)
        hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(f"installed {hook}")
        return 0

    baseline_path = root / args.baseline
    try:
        known = set() if args.command == "baseline" else load_baseline(baseline_path)
    except (ValueError, KeyError, AttributeError):
        print(f"error: {baseline_path} is damaged", file=sys.stderr)
        return 2
    cfg = Config(root, entropy=not args.no_entropy, baseline=known)
    try:
        if args.command == "staged":
            findings, blocked = scan_staged(cfg)
        elif args.command == "history":
            findings, blocked = scan_history(cfg, args.rev, args.max_count)
        else:
            findings, blocked = scan_files(args.paths, cfg, getattr(args, "all_files", False))
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if args.command == "baseline":
        write_baseline(baseline_path, findings)
        print(f"wrote {baseline_path.name} with {len(findings)} finding(s). Commit it; only new secrets will fail from now on.")
        return 0

    use_color = not args.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    out = report(findings, blocked, args.format, use_color)
    if out:
        print(out)
    if findings or blocked:
        if args.command == "staged" and args.format == "text":
            print("Commit stopped. Remove the secret, rotate it if it was real, or mark a false positive with "
                  "'# secret-guard: allow' on that line. To skip once: git commit --no-verify", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
