#!/usr/bin/env python3
"""Check release version consistency across Bee CLI and Apiary packaging inputs."""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class CheckError(Exception):
    pass


def expect_line(path, expected):
    file = ROOT / path
    try:
        lines = file.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise CheckError(f"Cannot read {path}: {exc}") from exc
    if expected not in lines:
        raise CheckError(f"{path}: expected '{expected}'")


def check():
    try:
        cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    except OSError as exc:
        raise CheckError(f"Cannot read Cargo.toml: {exc}") from exc
    match = re.search(r'^version = "([^"]+)"$', cargo, re.MULTILINE)
    if not match:
        raise CheckError("Cargo.toml has no workspace version")
    version = match.group(1)
    expect_line("packaging/arch/bee-cli/PKGBUILD", f"pkgver={version}")
    try:
        first = (ROOT / "packaging/debian/changelog").read_text(encoding="utf-8").splitlines()[0]
    except (OSError, IndexError) as exc:
        raise CheckError(f"Cannot read packaging/debian/changelog: {exc}") from exc
    if not first.startswith(f"bee ({version}) "):
        raise CheckError(
            f"packaging/debian/changelog: expected bee ({version}) in the first entry"
        )

    # 管理端独立发版，不能用 CLI 的版本覆盖桌面或 Android 包版本。
    try:
        apiary = json.loads((ROOT / "apps/apiary/package.json").read_text(encoding="utf-8"))["version"]
    except (OSError, ValueError, KeyError) as exc:
        raise CheckError(f"Cannot read apps/apiary/package.json: {exc}") from exc
    expect_line("apps/apiary/src-tauri/Cargo.toml", f'version = "{apiary}"')
    expect_line("apps/apiary/src-tauri/tauri.conf.json", f'  "version": "{apiary}",')
    expect_line("packaging/arch/bee-apiary/PKGBUILD", f"pkgver={apiary}")
    expect_line(
        "apps/apiary/src-tauri/gen/android/app/build.gradle.kts",
        f'        versionName = "{apiary}"',
    )


def main():
    try:
        check()
    except CheckError as exc:
        print(f"Version check: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
