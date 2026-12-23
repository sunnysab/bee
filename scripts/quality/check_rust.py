#!/usr/bin/env python3
"""Check staged Rust workspaces with rustfmt and Clippy without changing sources."""

import os
import shlex
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]

WORKSPACES = (
    {
        "manifest": "Cargo.toml",
        "paths": ("crates/",),
        "files": ("Cargo.toml", "Cargo.lock", ".cargo/config.toml", "rust-toolchain.toml"),
        "main": True,
    },
    {
        "manifest": "fuzz/Cargo.toml",
        "paths": ("fuzz/",),
    },
    {
        "manifest": "apps/apiary/src-tauri/Cargo.toml",
        "paths": ("apps/apiary/src-tauri/",),
    },
    {
        "manifest": "scripts/harness/connectivity-gateway/Cargo.toml",
        "paths": ("scripts/harness/connectivity-gateway/",),
    },
    {
        "manifest": "scripts/harness/connectivity-public-dht/Cargo.toml",
        "paths": ("scripts/harness/connectivity-public-dht/",),
    },
)

VENDORS = tuple(
    {
        "manifest": f"vendor/{name}/Cargo.toml",
        "paths": (f"vendor/{name}/",),
        "vendor": True,
    }
    for name in ("igd-next", "mainline", "portmapper", "xml-rs-budget")
)

ALL_WORKSPACES = (*WORKSPACES, *VENDORS)
GLOBAL_FORMAT_FILES = {"rustfmt.toml"}


class CheckError(Exception):
    pass


def staged_deleted():
    result = subprocess.run(
        ["git", "diff", "--cached", "--no-renames", "--diff-filter=D", "--name-only", "-z"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode:
        raise CheckError(result.stderr.decode("utf-8", "replace").strip())
    return [os.fsdecode(name) for name in result.stdout.split(b"\0") if name]


def normal(path):
    path = path.replace(os.sep, "/")
    return PurePosixPath(os.path.normpath(path)).as_posix()


def rust_relevant(path):
    name = PurePosixPath(path).name
    parts = PurePosixPath(path).parts
    if PurePosixPath(path).suffix in {".rs", ".proto"}:
        return True
    if name in {"Cargo.toml", "Cargo.lock"}:
        return True
    return name in {"config", "config.toml"} and ".cargo" in parts


def belongs(workspace, path):
    if workspace.get("main"):
        return path in workspace["files"] or (
            path.startswith(workspace["paths"]) and rust_relevant(path)
        )
    return path.startswith(workspace["paths"]) and rust_relevant(path)


def affected(changed):
    changed = [normal(path) for path in changed if path]
    format_all = bool(GLOBAL_FORMAT_FILES.intersection(changed))
    format_required = set()
    check_required = set()
    for workspace in ALL_WORKSPACES:
        if format_all:
            format_required.add(workspace["manifest"])
        if any(belongs(workspace, path) for path in changed):
            format_required.add(workspace["manifest"])
            check_required.add(workspace["manifest"])
    return format_required, check_required


def fmt_command(workspace):
    if workspace.get("main"):
        return ["cargo", "fmt", "--all", "--", "--check"]
    manifest = str(ROOT / workspace["manifest"])
    return ["cargo", "fmt", "--manifest-path", manifest, "--", "--check"]


def check_command(workspace):
    manifest = str(ROOT / workspace["manifest"])
    if workspace.get("vendor"):
        return ["cargo", "check", "--manifest-path", manifest, "--all-targets", "--locked"]
    if workspace.get("main"):
        return [
            "cargo",
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]
    return [
        "cargo",
        "clippy",
        "--manifest-path",
        manifest,
        "--all-targets",
        "--all-features",
        "--locked",
        "--",
        "-D",
        "warnings",
    ]


def commands(changed):
    format_required, check_required = affected(changed)
    result = []
    for workspace in ALL_WORKSPACES:
        if workspace["manifest"] in format_required:
            result.append(fmt_command(workspace))
    for workspace in ALL_WORKSPACES:
        if workspace["manifest"] in check_required:
            result.append(check_command(workspace))
    return result


def run(command):
    print("Rust checks: " + shlex.join(command), flush=True)
    try:
        result = subprocess.run(command, cwd=ROOT)
    except FileNotFoundError as exc:
        raise CheckError(f"command not found: {exc}") from exc
    except OSError as exc:
        raise CheckError(f"cannot run {command[0]}: {exc}") from exc
    if result.returncode:
        raise CheckError(f"command failed with exit code {result.returncode}: {command[0]}")


def main(argv=None):
    try:
        deleted = staged_deleted()
        for command in commands([*(sys.argv[1:] if argv is None else argv), *deleted]):
            run(command)
    except CheckError as exc:
        print(f"Rust checks: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
