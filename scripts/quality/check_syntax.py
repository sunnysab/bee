#!/usr/bin/env python3
"""Check staged Python and shell source files for syntax errors."""

import ast
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]


class CheckError(Exception):
    pass


def normal(path):
    return PurePosixPath(os.path.normpath(path.replace(os.sep, "/"))).as_posix()


def staged_text(path):
    result = subprocess.run(
        ["git", "show", f":{path}"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode == 0:
        return result.stdout
    candidate = ROOT / path
    if candidate.is_file():
        return candidate.read_bytes()
    return None


def shell_interpreter(path):
    name = PurePosixPath(path).name
    if path.startswith("packaging/debian/") and name in {"postinst", "postrm", "prerm"}:
        return "sh"
    if path.endswith(".sh"):
        return "bash"
    parts = PurePosixPath(path).parts
    if "packaging" in parts and "arch" in parts:
        if name == "PKGBUILD" or name.endswith(".install"):
            return "bash"
    return None


def check_python(path, data, failures):
    try:
        source = data.decode("utf-8")
        ast.parse(source, filename=path)
    except UnicodeDecodeError as exc:
        failures.append((path, f"invalid UTF-8: {exc}"))
    except SyntaxError as exc:
        failures.append((path, f"SyntaxError: {exc}"))


def check_shell(path, data, shell, failures):
    try:
        result = subprocess.run(
            [shell, "-n"],
            input=data,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise CheckError(f"command not found: {shell}") from exc
    except OSError as exc:
        raise CheckError(f"cannot run {shell}: {exc}") from exc
    if result.returncode:
        message = result.stderr.decode("utf-8", "replace").strip()
        failures.append((path, f"{shell} -n failed: {message}"))


def check(changed):
    failures = []
    for raw in changed:
        if not raw:
            continue
        path = normal(raw)
        if path.startswith("../") or path == ".." or PurePosixPath(path).is_absolute():
            continue
        interpreter = shell_interpreter(path)
        is_python = path.endswith(".py")
        if not is_python and interpreter is None:
            continue
        data = staged_text(path)
        if data is None:
            continue
        if is_python:
            check_python(path, data, failures)
        if interpreter is not None:
            check_shell(path, data, interpreter, failures)
    return failures


def main(argv=None):
    try:
        failures = check(sys.argv[1:] if argv is None else argv)
    except CheckError as exc:
        print(f"Syntax checks: {exc}", file=sys.stderr)
        return 1
    for path, message in failures:
        print(f"{path}: {message}", file=sys.stderr)
    if failures:
        print(f"Syntax checks: {len(failures)} file(s) failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
