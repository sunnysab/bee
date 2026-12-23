#!/usr/bin/env python3
"""Run Apiary typecheck and tests when the frontend or control protocol changes."""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
APIARY = ROOT / "apps/apiary"
PROTO = "crates/bee-control-protocol/proto/"
COMMANDS = (
    ["pnpm", "lint"],
    ["pnpm", "test"],
)


class CheckError(Exception):
    pass


def normal(path):
    return PurePosixPath(os.path.normpath(path.replace(os.sep, "/"))).as_posix()


def relevant(path):
    if path.startswith("apps/apiary/"):
        return not path.startswith("apps/apiary/src-tauri/")
    return path.startswith(PROTO)


def run(command):
    print("Apiary checks: " + shlex.join(command), flush=True)
    try:
        result = subprocess.run(command, cwd=APIARY)
    except FileNotFoundError as exc:
        raise CheckError(f"command not found: {exc}") from exc
    except OSError as exc:
        raise CheckError(f"cannot run {command[0]}: {exc}") from exc
    if result.returncode:
        raise CheckError(f"command failed with exit code {result.returncode}: {command[0]}")


def check(changed):
    changed = [normal(path) for path in changed if path]
    if not any(relevant(path) for path in changed):
        return
    for command in ("node", "pnpm", "protoc"):
        if shutil.which(command) is None:
            raise CheckError(f"command not found: {command}")
    if not (APIARY / "node_modules").is_dir():
        raise CheckError(
            "apps/apiary/node_modules is missing; run pnpm --dir apps/apiary install --frozen-lockfile"
        )
    if not (APIARY / "package.json").is_file():
        raise CheckError(f"missing manifest: {APIARY / 'package.json'}")
    for command in COMMANDS:
        run(command)


def main(argv=None):
    try:
        deleted = subprocess.run(
            ["git", "diff", "--cached", "--no-renames", "--diff-filter=D", "--name-only", "-z"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if deleted.returncode:
            raise CheckError(deleted.stderr.decode("utf-8", "replace").strip())
        names = [
            os.fsdecode(name) for name in deleted.stdout.split(b"\0") if name
        ]
        check([*(sys.argv[1:] if argv is None else argv), *names])
    except CheckError as exc:
        print(f"Apiary checks: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
