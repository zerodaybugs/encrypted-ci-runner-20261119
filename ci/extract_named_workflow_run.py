#!/usr/bin/env python3
from __future__ import annotations

import pathlib
import sys


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: extract_named_workflow_run.py WORKFLOW STEP_NAME OUTPUT")

    workflow = pathlib.Path(sys.argv[1])
    wanted = sys.argv[2]
    output_path = pathlib.Path(sys.argv[3])
    lines = workflow.read_text(encoding="utf-8").splitlines()
    marker = f"      - name: {wanted}"

    try:
        start = lines.index(marker)
    except ValueError as exc:
        raise SystemExit(f"step not found: {wanted}") from exc

    run_index = None
    for index in range(start + 1, min(len(lines), start + 12)):
        if lines[index] == "        run: |":
            run_index = index + 1
            break
    if run_index is None:
        raise SystemExit(f"run block not found: {wanted}")

    output: list[str] = []
    index = run_index
    while index < len(lines):
        line = lines[index]
        if line.startswith("          "):
            output.append(line[10:])
        elif line == "":
            output.append("")
        else:
            break
        index += 1

    if not output:
        raise SystemExit(f"empty run block: {wanted}")

    output_path.write_text("\n".join(output) + "\n", encoding="utf-8")
    print(f"EXTRACTED_LINES={len(output)}")
    print(f"OUTPUT={output_path}")


if __name__ == "__main__":
    main()
