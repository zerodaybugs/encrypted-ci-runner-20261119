#!/usr/bin/env python3
"""Ranks public non-test changes after a release tag for manual security review.

This is generic public-source analysis. A high score is not a vulnerability claim.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

TOKENS: dict[str, int] = {
    "cve": 20,
    "security": 12,
    "vulnerab": 12,
    "attack": 9,
    "malicious": 9,
    "untrusted": 9,
    "credential": 8,
    "authorization": 8,
    "authentication": 8,
    "permission": 7,
    "privilege": 9,
    "impersonat": 9,
    "channel binding": 12,
    "certificate": 6,
    "signature": 6,
    "validate": 5,
    "verification": 5,
    "fail closed": 10,
    "sanitize": 6,
    "normalize": 5,
    "canonical": 6,
    "path traversal": 12,
    "symlink": 8,
    "linktarget": 8,
    "getfullpath": 5,
    "ispathfullyqualified": 5,
    "startswith": 2,
    "ordinalignorecase": 4,
    "origin": 4,
    "host": 2,
    "redirect": 5,
    "proxy": 4,
    "tenant": 7,
    "claimsprincipal": 6,
    "nameidentifier": 7,
    "nonce": 6,
    "replay": 8,
    "secret": 7,
    "token": 4,
    "limit": 4,
    "max": 1,
    "overflow": 7,
    "oom": 8,
    "denial": 8,
    "race": 6,
    "lock": 2,
    "atomic": 4,
    "createfile": 4,
    "filemode.createnew": 7,
    "process.start": 8,
    "assembly.load": 8,
    "deserialize": 5,
    "type.gettype": 7,
    "throw": 2,
}

SKIP = re.compile(r"(?:^|/)(?:test|tests|benchmarks|samples|docs|eng|artifacts|obj|bin|ref)(?:/|$)", re.I)
SOURCE = re.compile(r"\.(?:cs|cpp|c|h|hpp|props|targets|csproj|xml|json)$", re.I)

@dataclass
class Result:
    score: int
    sha: str
    date: str
    subject: str
    files: list[str]
    matched_tokens: list[str]
    excerpt: str


def run(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True, errors="replace")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("repo", type=Path)
    p.add_argument("--base", required=True)
    p.add_argument("--head", required=True)
    p.add_argument("--since", required=True)
    p.add_argument("--json", type=Path, required=True)
    p.add_argument("--markdown", type=Path, required=True)
    p.add_argument("--limit", type=int, default=300)
    a = p.parse_args()

    format_str = "%H%x1f%aI%x1f%s"
    lines = run(a.repo, "log", f"--since={a.since}", f"--format={format_str}", f"{a.base}..{a.head}").splitlines()
    results: list[Result] = []
    for line in lines:
        sha, date, subject = line.split("\x1f", 2)
        names = [x for x in run(a.repo, "diff-tree", "--no-commit-id", "--name-only", "-r", sha).splitlines()
                 if x and SOURCE.search(x) and not SKIP.search(x)]
        if not names:
            continue
        try:
            patch = run(a.repo, "show", "--format=", "--unified=3", "--no-ext-diff", sha, "--", *names)
        except subprocess.CalledProcessError:
            continue
        lower = (subject + "\n" + patch).lower()
        tokens = [token for token in TOKENS if token in lower]
        score = sum(TOKENS[t] for t in tokens)
        # Prefer narrow, reviewable fixes over broad refactors.
        changed_lines = sum(1 for x in patch.splitlines() if x.startswith(("+", "-")) and not x.startswith(("+++", "---")))
        if changed_lines <= 120:
            score += 5
        elif changed_lines > 1500:
            score -= 10
        if len(names) <= 5:
            score += 4
        if score < 10:
            continue
        excerpt_lines = []
        for pline in patch.splitlines():
            if pline.startswith("diff --git") or pline.startswith("@@") or any(t in pline.lower() for t in tokens):
                excerpt_lines.append(pline)
            if len(excerpt_lines) >= 120:
                break
        results.append(Result(score, sha, date, subject, names, tokens, "\n".join(excerpt_lines)))

    results.sort(key=lambda r: (-r.score, r.date, r.sha))
    results = results[:a.limit]
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps({"count": len(results), "results": [asdict(r) for r in results]}, indent=2) + "\n")
    md = ["# Post-GA public hardening triage\n\n", f"Candidates: **{len(results)}**\n\n"]
    for i, r in enumerate(results, 1):
        md.append(f"## {i}. `{r.sha}` — score {r.score}\n\n")
        md.append(f"**{r.date} — {r.subject}**\n\n")
        md.append("Files:\n" + "".join(f"- `{x}`\n" for x in r.files) + "\n")
        md.append(f"Tokens: `{', '.join(r.matched_tokens)}`\n\n```diff\n{r.excerpt}\n```\n\n")
    a.markdown.write_text("".join(md))
    print(json.dumps({"count": len(results), "top": [asdict(x) for x in results[:20]]}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
