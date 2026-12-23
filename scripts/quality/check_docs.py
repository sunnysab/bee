#!/usr/bin/env python3
"""检查交付文档的命名、进度用语、表情符号和本地链接。"""

import os
import re
import subprocess
import sys
from html import unescape
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parents[2]
EXCLUDED = {
    ".git",
    ".idea",
    ".pi",
    ".agents",
    ".venv",
    ".worktree",
    ".worktrees",
    "__pycache__",
    "design",
    "dist",
    "node_modules",
    "target",
    "vendor",
}
STAGE = re.compile(
    r"(?i)(?<![a-z0-9])(?:(?:stage|phase|milestone)[\s_-]?(?:\d+|[a-z])|r\d+)(?![a-z0-9])"
)
STAGE_CN = re.compile(
    r"第[一二三四五六七八九十百\d]+轮"
    r"|第[一二三四五六七八九十百\d]+(?:批|次)(?:补充|迭代)"
    r"|^(?:补充|更正|更新)[:：]"
    r"|本轮"
)
PROGRESS = re.compile(
    r"(?:本轮|下一轮)(?:完成|继续|实现|验证|修复|自动验收)"
    r"|(?:本轮|上一轮|前几轮)(?:核查|抽查|补的|抽读|读|只确认|结论|所有|新增|发现|改)"
    r"|等待\s*agent|父代理|parent\s+agent|任务交接|TODO\s*[:：]\s*补充说明",
    re.I,
)
EMOJI = re.compile(
    "[\U0001f300-\U0001faff\u2700-\u27bf\u2b00-\u2bff\ufe0f\u2705\u274c\u26a0\u2b50]"
)
HTML_LINK = re.compile(r"""(?i)\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
PARSER = MarkdownIt("commonmark", {"html": True})


def git(*args):
    result = subprocess.run(
        ["git", *args], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    if result.returncode:
        raise RuntimeError(result.stderr.decode("utf-8", "replace").strip())
    return result


def names(data):
    return [os.fsdecode(x) for x in data.split(b"\0") if x]


def public(path):
    return not any(part.lower() in EXCLUDED for part in PurePosixPath(path).parts)


def template(target):
    return bool(re.search(r"\$\{[^{}]+\}|<[^<>]+>", target))


def decoded(value):
    for _ in range(3):
        new = unquote(value)
        if new == value:
            break
        value = new
    return value


def index_files():
    return set(names(git("ls-files", "-z", "--cached").stdout))


def tracked_target(target, tracked):
    if target == ".":
        return bool(tracked)
    return target in tracked or any(p.startswith(target.rstrip("/") + "/") for p in tracked)


def local_target(source, raw):
    url = urlsplit(unescape(raw.strip()))
    if url.scheme or url.netloc:
        return None
    path = decoded(url.path)
    if not path or template(path):
        return None
    if path.startswith("/"):
        target = os.path.normpath(path.lstrip("/"))
    else:
        target = os.path.normpath(os.path.join(os.path.dirname(source), path))
    return target.replace(os.sep, "/")


def link_target(source, raw, tracked):
    target = local_target(source, raw)
    if target is None:
        return True
    if target == ".." or target.startswith("../"):
        return False
    return tracked_target(target, tracked)


def content(path, tracked):
    if path in tracked:
        entry = git("ls-files", "-s", "-z", "--", path).stdout
        if entry.startswith(b"120000 "):
            return None
        result = git("show", ":" + path)
        return result.stdout.decode("utf-8", "replace")
    candidate = ROOT / path
    try:
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(ROOT) or not resolved.is_file():
            return None
        if any(p.is_symlink() for p in [candidate, *candidate.parents] if p != Path(".")):
            return None
        return resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeError, RuntimeError):
        return None


def inspect(path, text, tracked, deleted=None):
    errors = []
    tokens = PARSER.parse(text)
    heading = False
    for token in tokens:
        if token.type == "heading_open":
            heading = True
            continue
        if token.type == "heading_close":
            heading = False
            continue
        if token.type not in ("inline", "html_block"):
            continue
        line = (token.map[0] + 1) if token.map else 1
        links = []
        children = token.children or []
        for child in children:
            if child.type in ("link_open", "image"):
                target = child.attrGet("href" if child.type == "link_open" else "src")
                if target:
                    links.append(target)
            if child.type == "html_inline":
                links.extend(
                    next(x for x in m.groups() if x is not None)
                    for m in HTML_LINK.finditer(child.content)
                )
        if token.type == "html_block":
            links.extend(
                next(x for x in m.groups() if x is not None)
                for m in HTML_LINK.finditer(token.content)
            )
        if deleted is None:
            # 文档规则只检查正文；代码块和行内代码是示例，不参与用语判断。
            prose = "".join(c.content for c in children if c.type in ("text", "html_inline"))
            if PROGRESS.search(prose):
                errors.append(
                    (line, "progress-placeholder", "agent progress placeholder in delivered prose")
                )
            if (
                heading
                and token.type == "inline"
                and (STAGE.search(prose) or STAGE_CN.search(prose))
            ):
                errors.append((line, "stage-heading", "agent stage heading in delivered prose"))
            if EMOJI.search(prose):
                errors.append((line, "emoji", "emoji in delivered prose; use words"))
        for target in links:
            if deleted is not None:
                resolved = local_target(path, target)
                if resolved is None or not any(
                    old == resolved or resolved == "." or old.startswith(resolved.rstrip("/") + "/")
                    for old in deleted
                ):
                    continue
            if not link_target(path, target, tracked):
                errors.append((line, "local-link", f"untracked or missing target: {target}"))
    return errors


def main(argv=None):
    try:
        filenames = sys.argv[1:] if argv is None else argv
        tracked = index_files()
        selected = {
            os.path.normpath(name).replace(os.sep, "/") for name in filenames if name
        }
        deleted = set(
            names(
                git(
                    "diff",
                    "--cached",
                    "--no-renames",
                    "--diff-filter=D",
                    "--name-only",
                    "-z",
                ).stdout
            )
        )
        failures = []
        for name in sorted(selected):
            path = os.path.normpath(name).replace(os.sep, "/")
            if path.startswith("../") or path == ".." or os.path.isabs(path) or not public(path):
                continue
            if any(STAGE.search(part) for part in PurePosixPath(path).parts):
                failures.append(
                    (path, 1, "stage-path", "development iteration in path; use a functional name")
                )
            if path.lower().endswith((".md", ".markdown")):
                text = content(path, tracked)
                if text is not None:
                    failures.extend((path, *e) for e in inspect(path, text, tracked))
        if deleted:
            for path in sorted(tracked - selected):
                if public(path) and path.lower().endswith((".md", ".markdown")):
                    text = content(path, tracked)
                    if text is not None:
                        failures.extend((path, *e) for e in inspect(path, text, tracked, deleted))
        for path, line, rule, message in sorted(failures):
            print(f"{path}:{line}: {rule}: {message}")
        if failures:
            print(f"Documentation checks: {len(failures)} issue(s) found", file=sys.stderr)
            return 1
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Documentation checks: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
