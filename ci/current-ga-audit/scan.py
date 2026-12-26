#!/usr/bin/env python3
"""Generic source-only triage for public .NET current-GA code.

The output is a candidate index for manual review, not a vulnerability verdict.
No portal, account, or private research data is processed.
"""
from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

EXCLUDED_PARTS = {
    "test", "tests", "samples", "benchmarks", "perf", "artifacts", "obj", "bin",
    "ref", "tools", "docs", "documentation", "eng", "generated", "gen",
}

PATTERNS: dict[str, tuple[re.Pattern[str], int]] = {
    "channel_binding": (re.compile(r"\b(?:TransportContext|ChannelBinding|ExtendedProtection|NegotiateAuthentication)\b"), 8),
    "auth_policy": (re.compile(r"\b(?:AuthenticationSchemes|AuthorizationPolicy|ClaimsPrincipal|FindFirst|FindAll|NameIdentifier)\b"), 6),
    "security_decision": (re.compile(r"\b(?:Authorize|Authenticate|Validate|Verify|IsAllowed|IsTrusted|KnownProx|AllowedHosts|RequireClaim)\b"), 4),
    "canonicalization": (re.compile(r"\b(?:Normalize\s*\(|ToLowerInvariant\s*\(|ToUpperInvariant\s*\(|OrdinalIgnoreCase|InvariantCultureIgnoreCase|IdnMapping|UnescapeDataString)"), 5),
    "uri_boundary": (re.compile(r"\b(?:Uri\.TryCreate|new\s+Uri\s*\(|HostString|PathString|IsBaseOf|DnsSafeHost|Authority|Origin)\b"), 4),
    "path_boundary": (re.compile(r"\b(?:Path\.Combine|Path\.Join|GetFullPath|GetRelativePath|ExtractTo|EntryName|LinkTarget|ResolveLinkTarget)\b"), 5),
    "shared_temp": (re.compile(r"\b(?:GetTempPath|GetTempFileName|ProgramData|CommonApplicationData|Shared)\b"), 6),
    "file_write": (re.compile(r"\b(?:FileMode\.(?:Create|CreateNew|OpenOrCreate|Truncate)|WriteAllBytes|WriteAllText|CreateSymbolicLink|Move\s*\(|Replace\s*\()"), 5),
    "code_execution": (re.compile(r"\b(?:Process\.Start|Assembly\.Load|AssemblyLoadContext|Activator\.CreateInstance|Type\.GetType|MSBuild|buildTransitive)\b"), 8),
    "deserialization": (re.compile(r"\b(?:Deserialize|ReadObject|BinaryFormatter|LosFormatter|NetDataContractSerializer|XmlSerializer|DataContractSerializer)\b"), 5),
    "reflection": (re.compile(r"\b(?:GetType\s*\(|GetMethod\s*\(|GetProperty\s*\(|MakeGenericType|CreateDelegate)\b"), 3),
    "cache_key": (re.compile(r"\b(?:ConcurrentDictionary|MemoryCache|IMemoryCache|HybridCache|OutputCache|CacheKey|GetOrCreate)\b"), 4),
    "unbounded": (re.compile(r"\b(?:ArrayBufferWriter|MemoryStream|ReadToEnd|CopyToAsync|ToArray\s*\(|new\s+byte\s*\[|new\s+char\s*\[)"), 3),
    "network_input": (re.compile(r"\b(?:HttpContext|HttpRequest|Headers|Query|Form|RequestBody|Socket|SslStream|NetworkStream|PipeReader)\b"), 3),
    "redirect": (re.compile(r"\b(?:Redirect|Location|ReturnUrl|CallbackPath|ForwardedHeaders|Proxy)\b"), 4),
    "crypto_contract": (re.compile(r"\b(?:Nonce|IV|AssociatedData|Signature|Certificate|PublicKey|KeyId|Algorithm|Encrypt|Decrypt)\b"), 3),
}

COMBOS: tuple[tuple[frozenset[str], int, str], ...] = (
    (frozenset({"network_input", "unbounded"}), 10, "remote-input/unbounded-allocation"),
    (frozenset({"path_boundary", "file_write"}), 12, "path-to-write"),
    (frozenset({"shared_temp", "file_write"}), 12, "shared-location-write"),
    (frozenset({"canonicalization", "security_decision"}), 10, "canonicalization-security-decision"),
    (frozenset({"uri_boundary", "redirect"}), 8, "URI/redirect-boundary"),
    (frozenset({"auth_policy", "cache_key"}), 10, "identity/cache-partition"),
    (frozenset({"channel_binding", "network_input"}), 10, "channel-binding-transport"),
    (frozenset({"deserialization", "reflection"}), 8, "deserialization/reflection"),
    (frozenset({"code_execution", "path_boundary"}), 12, "path-to-code-execution"),
    (frozenset({"crypto_contract", "cache_key"}), 8, "crypto/cache-key"),
)

@dataclass(frozen=True)
class Finding:
    score: int
    path: str
    start_line: int
    end_line: int
    labels: list[str]
    combos: list[str]
    excerpt: str


def iter_cs(root: Path) -> Iterable[Path]:
    for path in root.rglob("*.cs"):
        if {part.lower() for part in path.parts} & EXCLUDED_PARTS:
            continue
        yield path


def classify(text: str) -> tuple[int, list[str], list[str]]:
    labels: list[str] = []
    score = 0
    for label, (pattern, weight) in PATTERNS.items():
        if pattern.search(text):
            labels.append(label)
            score += weight
    label_set = frozenset(labels)
    combo_names: list[str] = []
    for needed, bonus, name in COMBOS:
        if needed <= label_set:
            score += bonus
            combo_names.append(name)
    return score, labels, combo_names


def scan(root: Path, minimum: int, limit: int) -> list[Finding]:
    out: list[Finding] = []
    for path in iter_cs(root):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        except OSError:
            continue
        raw: list[Finding] = []
        for idx, line in enumerate(lines):
            if not line.strip() or line.lstrip().startswith(("//", "*", "///")):
                continue
            start, end = max(0, idx - 6), min(len(lines), idx + 7)
            text = "".join(lines[start:end])
            score, labels, combos = classify(text)
            if score < minimum or not combos:
                continue
            excerpt = "".join(f"{n + 1:6d}: {lines[n]}" for n in range(start, end))
            raw.append(Finding(score, str(path.relative_to(root)), start + 1, end, labels, combos, excerpt))
        raw.sort(key=lambda f: (-f.score, f.start_line))
        kept: list[Finding] = []
        for item in raw:
            if any(not (item.end_line < old.start_line or item.start_line > old.end_line) for old in kept):
                continue
            kept.append(item)
        out.extend(kept)
    out.sort(key=lambda f: (-f.score, f.path, f.start_line))
    return out[:limit]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("root", type=Path)
    p.add_argument("--minimum", type=int, default=22)
    p.add_argument("--limit", type=int, default=700)
    p.add_argument("--json", type=Path, required=True)
    p.add_argument("--markdown", type=Path, required=True)
    a = p.parse_args()

    findings = scan(a.root, a.minimum, a.limit)
    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps({"count": len(findings), "findings": [asdict(x) for x in findings]}, indent=2) + "\n")
    md = ["# Current-GA trust-boundary triage\n\n", f"Candidates: **{len(findings)}**\n\n"]
    for i, f in enumerate(findings, 1):
        md += [
            f"## {i}. `{f.path}:{f.start_line}-{f.end_line}` — score {f.score}\n\n",
            f"Labels: `{', '.join(f.labels)}`  \nCombos: `{', '.join(f.combos)}`\n\n",
            "```csharp\n", f.excerpt, "```\n\n",
        ]
    a.markdown.write_text("".join(md))
    print(json.dumps({"count": len(findings), "top": [asdict(x) for x in findings[:20]]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
