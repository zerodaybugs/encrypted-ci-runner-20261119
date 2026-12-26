#!/usr/bin/env python3
"""Rank public post-GA source changes using GitHub's REST API.

This scanner consumes only public repository metadata and patches. Its output
is triage material, not a vulnerability claim.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

TOKENS: dict[str, int] = {
    "cve": 25, "security": 15, "vulnerab": 14, "attack": 10,
    "malicious": 10, "untrusted": 10, "credential": 9,
    "authorization": 9, "authentication": 9, "permission": 7,
    "privilege": 10, "impersonat": 10, "channel binding": 14,
    "certificate": 6, "signature": 7, "validate": 5,
    "verification": 5, "fail closed": 11, "sanitize": 7,
    "normalize": 5, "canonical": 7, "path traversal": 14,
    "symlink": 9, "linktarget": 9, "getfullpath": 5,
    "ispathfullyqualified": 6, "ordinalignorecase": 5,
    "origin": 5, "redirect": 6, "proxy": 5, "tenant": 8,
    "claimsprincipal": 7, "nameidentifier": 8, "nonce": 7,
    "replay": 9, "secret": 8, "token": 4, "limit": 4,
    "overflow": 8, "oom": 10, "denial": 9, "race": 7,
    "atomic": 5, "filemode.createnew": 8, "process.start": 9,
    "assembly.load": 9, "deserialize": 6, "type.gettype": 8,
    "https": 4, "tls": 5, "sspi": 7, "kerberos": 8, "ntlm": 8,
    "acl": 7, "trusted": 4, "policy": 3, "escape": 4,
    "decode": 4, "encode": 4, "host": 2, "uri": 2,
}

SKIP = re.compile(r"(?:^|/)(?:test|tests|benchmarks|samples|docs|eng|artifacts|obj|bin|ref)(?:/|$)", re.I)
SOURCE = re.compile(r"\.(?:cs|cpp|c|h|hpp|props|targets|csproj|xml|json|ps1|sh)$", re.I)

@dataclass
class Result:
    score: int
    sha: str
    date: str
    subject: str
    html_url: str
    files: list[str]
    matched_tokens: list[str]
    additions: int
    deletions: int
    excerpt: str

class Api:
    def __init__(self, token: str):
        self.token = token

    def get(self, url: str, retries: int = 4):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "current-ga-public-audit",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        last = None
        for attempt in range(retries):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
                    return json.load(r)
            except (urllib.error.URLError, TimeoutError) as e:
                last = e
                time.sleep(2 ** attempt)
        raise RuntimeError(f"GET failed: {url}: {last}")


def compact_patch(files: list[dict], tokens: list[str], limit: int = 140) -> str:
    out: list[str] = []
    for f in files:
        patch = f.get("patch") or ""
        if not patch:
            continue
        out.append(f"diff -- {f.get('filename')}")
        for line in patch.splitlines():
            low = line.lower()
            if line.startswith("@@") or any(t in low for t in tokens):
                out.append(line)
            if len(out) >= limit:
                return "\n".join(out)
    return "\n".join(out)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--repo", required=True)
    p.add_argument("--since", required=True)
    p.add_argument("--limit", type=int, default=250)
    p.add_argument("--json", type=Path, required=True)
    p.add_argument("--markdown", type=Path, required=True)
    a = p.parse_args()

    api = Api(os.environ.get("GITHUB_TOKEN", ""))
    owner, name = a.repo.split("/", 1)
    qs = urllib.parse.urlencode({"sha": "main", "since": a.since, "per_page": 100})
    commits = api.get(f"https://api.github.com/repos/{owner}/{name}/commits?{qs}")

    results: list[Result] = []
    for idx, item in enumerate(commits):
        sha = item["sha"]
        details = api.get(f"https://api.github.com/repos/{owner}/{name}/commits/{sha}")
        subject = details["commit"]["message"].splitlines()[0]
        date = details["commit"]["committer"]["date"]
        files = [f for f in details.get("files", [])
                 if SOURCE.search(f.get("filename", "")) and not SKIP.search(f.get("filename", ""))]
        if not files:
            continue
        combined = subject + "\n" + "\n".join((f.get("patch") or "") for f in files)
        lower = combined.lower()
        tokens = [t for t in TOKENS if t in lower]
        score = sum(TOKENS[t] for t in tokens)
        changed = sum((f.get("changes") or 0) for f in files)
        if changed <= 120:
            score += 6
        elif changed > 1800:
            score -= 12
        if len(files) <= 5:
            score += 4
        # Favor product source over build infrastructure.
        if any("/src/" in f.get("filename", "") or f.get("filename", "").startswith("src/") for f in files):
            score += 4
        if score < 12:
            continue
        results.append(Result(
            score=score,
            sha=sha,
            date=date,
            subject=subject,
            html_url=details["html_url"],
            files=[f["filename"] for f in files],
            matched_tokens=tokens,
            additions=sum(f.get("additions") or 0 for f in files),
            deletions=sum(f.get("deletions") or 0 for f in files),
            excerpt=compact_patch(files, tokens),
        ))
        if idx and idx % 25 == 0:
            print(json.dumps({"repo": a.repo, "processed": idx + 1, "candidates": len(results)}), flush=True)

    results.sort(key=lambda r: (-r.score, r.date, r.sha))
    results = results[:a.limit]
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps({"repo": a.repo, "since": a.since, "count": len(results), "results": [asdict(r) for r in results]}, indent=2) + "\n")
    md = [f"# Post-GA public hardening triage — `{a.repo}`\n\n", f"Candidates: **{len(results)}**\n\n"]
    for i, r in enumerate(results, 1):
        md.append(f"## {i}. `{r.sha}` — score {r.score}\n\n")
        md.append(f"**{r.date} — {r.subject}**\n\n")
        md.append("Files:\n" + "".join(f"- `{x}`\n" for x in r.files) + "\n")
        md.append(f"Tokens: `{', '.join(r.matched_tokens)}`\n\n```diff\n{r.excerpt}\n```\n\n")
    a.markdown.write_text("".join(md))
    print(json.dumps({"repo": a.repo, "count": len(results), "top": [asdict(x) for x in results[:15]]}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
