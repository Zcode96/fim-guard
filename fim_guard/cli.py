"""fim-guard command line.

  fim-guard init  <folder> -b baseline.json   record the current state
  fim-guard check <folder> -b baseline.json   compare against it

The signing key is read from the FIM_KEY environment variable.
Exit codes for check: 0 no changes, 3 changes found, 4 baseline invalid.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .core import BaselineError, check, create_baseline, save_baseline

EXIT_CHANGES = 3
EXIT_BAD_BASELINE = 4


def get_key() -> bytes | None:
    key = os.environ.get("FIM_KEY", "")
    if len(key) < 16:
        print("error: set FIM_KEY to a secret of at least 16 characters", file=sys.stderr)
        return None
    return key.encode()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fim-guard", description="File integrity monitor with a signed baseline.")
    sub = p.add_subparsers(dest="command", required=True)
    for name, help_text in [("init", "create a baseline"), ("check", "compare a folder to its baseline")]:
        s = sub.add_parser(name, help=help_text)
        s.add_argument("folder", type=Path)
        s.add_argument("-b", "--baseline", type=Path, default=Path("baseline.json"))
        if name == "init":
            s.add_argument("-x", "--exclude", action="append", default=[], help="glob to skip, e.g. '*.log' (repeatable)")
        else:
            s.add_argument("--json", action="store_true", help="print the result as JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    key = get_key()
    if key is None:
        return 1
    if not args.folder.is_dir():
        print(f"error: {args.folder} is not a folder", file=sys.stderr)
        return 1

    if args.command == "init":
        baseline = create_baseline(args.folder, key, args.exclude)
        save_baseline(baseline, args.baseline)
        print(f"Baseline saved to {args.baseline} ({len(baseline['payload']['files'])} files).")
        return 0

    try:
        changes = check(args.folder, args.baseline, key)
    except BaselineError as e:
        print(f"ALERT: {e}", file=sys.stderr)
        return EXIT_BAD_BASELINE

    if args.json:
        print(json.dumps(changes.to_dict(), indent=2))
    elif changes.clean:
        print("No changes.")
    else:
        for path in changes.added:
            print(f"ADDED     {path}")
        for path in changes.removed:
            print(f"REMOVED   {path}")
        for path in changes.modified:
            print(f"MODIFIED  {path}")
        for path, old, new in changes.permissions:
            print(f"PERMS     {path}  {old} -> {new}")
    return 0 if changes.clean else EXIT_CHANGES
