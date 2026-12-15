#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
from typing import Any

MODIFIED_FILES = [
    "src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Collection/JsonCollectionConverter.cs",
    "src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Collection/JsonDictionaryConverter.cs",
    "src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Object/ObjectDefaultConverter.cs",
    "src/libraries/System.Text.Json/src/System/Text/Json/Serialization/Converters/Object/ObjectWithParameterizedConstructorConverter.cs",
    "src/libraries/System.Text.Json/src/System/Text/Json/Serialization/JsonSerializer.Read.HandleMetadata.cs",
]

OLD_RESOLVER = """        internal static T ResolveReferenceId<T>(ref ReadStack state)
        {
            Debug.Assert(!typeof(T).IsValueType);
            Debug.Assert(state.ReferenceId != null);

            string referenceId = state.ReferenceId;
            object value = state.ReferenceResolver.ResolveReference(referenceId);
            state.ReferenceId = null;

            try
            {
                return (T)value;
            }
            catch (InvalidCastException)
            {
                ThrowHelper.ThrowInvalidOperationException_MetadataReferenceOfTypeCannotBeAssignedToType(
                    referenceId, value.GetType(), typeof(T));
                return default!;
            }
        }
"""

NEW_RESOLVER = """        internal static T ResolveReferenceId<T>(JsonTypeInfo jsonTypeInfo, ref ReadStack state)
        {
            Debug.Assert(!typeof(T).IsValueType);
            Debug.Assert(state.ReferenceId != null);

            string referenceId = state.ReferenceId;
            object value = state.ReferenceResolver.ResolveReference(referenceId);
            state.ReferenceId = null;

            T typedValue;
            try
            {
                typedValue = (T)value;
            }
            catch (InvalidCastException)
            {
                ThrowHelper.ThrowInvalidOperationException_MetadataReferenceOfTypeCannotBeAssignedToType(
                    referenceId, value.GetType(), typeof(T));
                return default!;
            }

            if (jsonTypeInfo.PolymorphicTypeResolver is PolymorphicTypeResolver resolver)
            {
                try
                {
                    resolver.TryGetDerivedJsonTypeInfo(value.GetType(), out _, out _);
                }
                catch (NotSupportedException)
                {
                    // A $ref must not bypass the polymorphic contract of its declared target.
                    // Surface an unsupported resolved runtime type as malformed JSON input.
                    ThrowHelper.ThrowJsonException_DeserializeUnableToConvertValue(jsonTypeInfo.Type);
                }
            }

            return typedValue;
        }
"""


def run(args: list[str], cwd: pathlib.Path | None = None, capture: bool = False) -> str:
    result = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    return result.stdout if capture else ""


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_evidence(path: pathlib.Path) -> dict[str, Any]:
    lines = path.read_text(errors="replace").splitlines()
    if lines.count("RESULT=PASS") != 1 or "RESULT=FAIL" in lines:
        raise SystemExit(f"{path.name}: invalid result markers")
    rows = [json.loads(line[len("EVIDENCE_JSON="):]) for line in lines if line.startswith("EVIDENCE_JSON=")]
    if len(rows) != 1:
        raise SystemExit(f"{path.name}: evidence row count {len(rows)}")
    return rows[0]


def transform(args: argparse.Namespace) -> None:
    root = pathlib.Path(args.source_root).resolve()
    evidence = pathlib.Path(args.evidence_dir).resolve()
    old_patch = pathlib.Path(args.old_patch).resolve()
    evidence.mkdir(parents=True, exist_ok=True)

    include_args: list[str] = []
    for path in MODIFIED_FILES[:-1]:
        include_args.append(f"--include={path}")
    run(["git", "apply", *include_args, str(old_patch)], cwd=root)

    resolver_path = root / MODIFIED_FILES[-1]
    text = resolver_path.read_text()
    count = text.count(OLD_RESOLVER)
    if count != 1:
        raise SystemExit(f"exact v10 resolver body count={count}")
    resolver_path.write_text(text.replace(OLD_RESOLVER, NEW_RESOLVER))

    run(["git", "diff", "--check"], cwd=root)
    names = sorted(run(["git", "diff", "--name-only"], cwd=root, capture=True).splitlines())
    if names != sorted(MODIFIED_FILES):
        raise SystemExit(f"modified path mismatch: {names}")

    patch_path = evidence / "target-contract-reference-validation-v10.patch"
    patch_path.write_bytes(subprocess.check_output(["git", "diff", "--binary"], cwd=root))
    if patch_path.stat().st_size == 0:
        raise SystemExit("generated patch is empty")
    run(["git", "apply", "-R", "--check", str(patch_path)], cwd=root)

    patch_hash = sha256(patch_path)
    (evidence / "net10-patch.sha256").write_text(f"{patch_hash}  {patch_path.name}\n")
    print(json.dumps({"patch": str(patch_path), "sha256": patch_hash, "modifiedFiles": names}, sort_keys=True))


def verify(args: argparse.Namespace) -> None:
    root = pathlib.Path(args.evidence_dir)
    files = sorted(root.glob(args.prefix + "*.log"))
    if len(files) != args.count:
        raise SystemExit(f"{args.prefix}: expected {args.count}, found {len(files)}")

    for path in files:
        row = parse_evidence(path)
        if row.get("result") != "PASS":
            raise SystemExit(f"{path.name}: result")
        if row.get("mode") != args.mode:
            raise SystemExit(f"{path.name}: mode {row.get('mode')}")
        if row.get("runtimeVersion") != args.runtime:
            raise SystemExit(f"{path.name}: runtime")
        if row.get("requestedSdk") != args.sdk:
            raise SystemExit(f"{path.name}: sdk")
        if row.get("systemTextJsonAssemblySha256") != args.assembly_hash:
            raise SystemExit(f"{path.name}: assembly hash")

        raw = row["rawContractMatrix"]
        http = row["httpMatrix"]
        for key in (
            "directSignInRejected",
            "directPhysicalRejected",
            "directParameterizedRejected",
            "directCollectionRejected",
            "directDictionaryRejected",
            "sharedSignInSerializationRejected",
        ):
            if raw.get(key) is not True:
                raise SystemExit(f"{path.name}: invariant {key}")
        if raw.get("admittedReferenceAccepted") is not True or raw.get("nonPolymorphicAssignableReferenceAccepted") is not True:
            raise SystemExit(f"{path.name}: compatibility control")

        reference_keys = (
            "signInReferenceRejected",
            "physicalReferenceRejected",
            "parameterizedReferenceRejected",
            "collectionReferenceRejected",
            "dictionaryReferenceRejected",
        )
        if args.mode == "source-fixed":
            for key in reference_keys:
                if raw.get(key) is not True:
                    raise SystemExit(f"{path.name}: fix failed {key}")
            if http["crossContractSignInReference"]["SetCookiePresent"]:
                raise SystemExit(f"{path.name}: cookie remains")
            if http["crossContractSignInReference"]["adminGranted"]:
                raise SystemExit(f"{path.name}: admin remains")
            if http["crossContractPhysicalReference"]["matchesProtectedCanary"]:
                raise SystemExit(f"{path.name}: canary remains")
        else:
            for key in reference_keys:
                if raw.get(key) is not False:
                    raise SystemExit(f"{path.name}: vulnerable path rejected {key}")
            if not http["crossContractSignInReference"]["SetCookiePresent"]:
                raise SystemExit(f"{path.name}: cookie missing")
            if not http["crossContractSignInReference"]["adminGranted"]:
                raise SystemExit(f"{path.name}: admin missing")
            if not http["crossContractPhysicalReference"]["matchesProtectedCanary"]:
                raise SystemExit(f"{path.name}: canary missing")

    print(json.dumps({"prefix": args.prefix, "count": len(files), "mode": args.mode, "result": "PASS"}, sort_keys=True))


def final(args: argparse.Namespace) -> None:
    root = pathlib.Path(args.evidence_dir)
    matrix = {
        "stock-net10-run": (3, "vulnerable", args.stock_hash),
        "fixed-net10-run": (3, "source-fixed", args.fixed_hash),
        "revert-net10-run": (3, "vulnerable", args.revert_hash),
    }
    runs: list[dict[str, Any]] = []
    for prefix, (count, mode, assembly_hash) in matrix.items():
        files = sorted(root.glob(prefix + "*.log"))
        if len(files) != count:
            raise SystemExit(f"{prefix}: count")
        for path in files:
            row = parse_evidence(path)
            if row.get("result") != "PASS" or row.get("mode") != mode or row.get("systemTextJsonAssemblySha256") != assembly_hash:
                raise SystemExit(f"{path.name}: final identity")
            runs.append({
                "file": path.name,
                "mode": mode,
                "assemblySha256": assembly_hash,
                "sha256": sha256(path),
            })

    clean_path = root / "source-clean-after-revert.txt"
    if clean_path.read_text() != "":
        raise SystemExit("tracked source not clean after revert")
    if args.fixed_hash == args.revert_hash:
        raise SystemExit("fixed and revert binaries are identical")

    receipt = {
        "schema": "stj-r30-net10-release-specific-causal-go-gate-v1",
        "result": "PASS",
        "sdk": args.sdk,
        "runtime": args.runtime,
        "releaseCommit": args.release_commit,
        "shippingAssemblySha256": args.stock_hash,
        "releaseSpecificPatchSha256": args.patch_hash,
        "fixedBuildSha256": args.fixed_hash,
        "revertBuildSha256": args.revert_hash,
        "stockRuns": 3,
        "fixedRuns": 3,
        "revertRuns": 3,
        "sourceFixBlocksAllFiveReferencePaths": True,
        "sourceFixPreservesCompatibilityControls": True,
        "exactSourceRevertRestoresAllFivePathsAndBothFirstPartyConsequences": True,
        "exactSourceBytesRestoredAfterReverseApply": True,
        "trackedSourceCleanAfterRevert": True,
        "revertBinaryMatchesShippingBinary": args.revert_hash == args.stock_hash,
        "runs": runs,
    }
    out = root / "R30_NET10_FINAL_CAUSAL_GO_GATE.json"
    out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, indent=2, sort_keys=True))
    print("R30_NET10_FINAL_CAUSAL_GO_GATE=PASS")


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    p_transform = sub.add_parser("transform")
    p_transform.add_argument("--source-root", required=True)
    p_transform.add_argument("--evidence-dir", required=True)
    p_transform.add_argument("--old-patch", required=True)
    p_transform.set_defaults(func=transform)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--evidence-dir", required=True)
    p_verify.add_argument("--prefix", required=True)
    p_verify.add_argument("--count", type=int, required=True)
    p_verify.add_argument("--mode", choices=("vulnerable", "source-fixed"), required=True)
    p_verify.add_argument("--runtime", required=True)
    p_verify.add_argument("--sdk", required=True)
    p_verify.add_argument("--assembly-hash", required=True)
    p_verify.set_defaults(func=verify)

    p_final = sub.add_parser("final")
    p_final.add_argument("--evidence-dir", required=True)
    p_final.add_argument("--sdk", required=True)
    p_final.add_argument("--runtime", required=True)
    p_final.add_argument("--release-commit", required=True)
    p_final.add_argument("--stock-hash", required=True)
    p_final.add_argument("--patch-hash", required=True)
    p_final.add_argument("--fixed-hash", required=True)
    p_final.add_argument("--revert-hash", required=True)
    p_final.set_defaults(func=final)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
