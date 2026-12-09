"""Rename the project, without touching the working tree unless asked.

The tool ships under one name and has to be able to become another one quickly:
package directory, every import, pyproject metadata, CLI entry points, docs
titles, tests, fixtures, environment variables and generated sample reports.

What is deliberately *not* renamed: the upstream attribution. Every occurrence of
``AlmunharifHamoudi`` (and the repository URL that carries it) is masked before
the substitution and restored afterwards, so the MIT upstream credit survives
whatever the project is called.

Usage
-----
    # dry run: write a renamed copy, leave the repository untouched
    python3 tools/rename_project.py --name "SpecterScan" --dest /tmp/specterscan

    # in place (asks for nothing, so script it deliberately)
    python3 tools/rename_project.py --name "SpecterScan" --apply

Then prove it:

    cd /tmp/specterscan && python3 -m pytest -q
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

OLD_PACKAGE = "zerospecter"
OLD_DISPLAY = "ZeroSpecter"
OLD_ENV = "ZEROSPECTER"

#: Never rewritten: the upstream project this one is derived from.
PROTECTED = (
    "AlmunharifHamoudi/zerospecter",
    "AlmunharifHamoudi/zerospecter.git",
    "AlmunharifHamoudi",
)

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "build",
    "dist",
    "node_modules",
}
SKIP_SUFFIXES = {".pyc", ".pyo", ".so", ".zip", ".whl"}
#: The upstream licence text is never rewritten: it is the original grant.
SKIP_FILES = {"LICENSE"}
TEXT_SUFFIXES = {
    "",
    ".py",
    ".md",
    ".txt",
    ".toml",
    ".cfg",
    ".ini",
    ".json",
    ".yaml",
    ".yml",
    ".html",
    ".j2",
    ".js",
    ".css",
    ".sh",
    ".sarif",
    ".csv",
    ".xml",
}


def derive(name: str) -> tuple[str, str, str]:
    """``"Specter Scan"`` -> ("SpecterScan", "specterscan", "SPECTERSCAN").

    The brand is the name without spaces, so a two-word name still produces a
    usable console script and a clean import path.
    """
    display = "".join(name.split())
    if not (2 <= len(display) <= 40):
        raise SystemExit("the name must be 2-40 characters")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]*", display):
        raise SystemExit("the name may only use letters, digits, spaces, dot, dash and underscore")
    package = re.sub(r"[^a-z0-9]", "", display.lower())
    if not package or not package[0].isalpha():
        raise SystemExit("the name must start with a letter")
    if package in {"test", "tests", "main", "core"}:
        raise SystemExit("that name would collide with a standard module")
    return display, package, package.upper()


def is_text(path: Path) -> bool:
    return path.suffix.lower() in TEXT_SUFFIXES


def copy_tree(source: Path, dest: Path) -> None:
    def ignore(directory: str, names: list[str]) -> set[str]:
        return {
            name
            for name in names
            if name in SKIP_DIRS or Path(name).suffix in SKIP_SUFFIXES
        }

    shutil.copytree(source, dest, ignore=ignore, symlinks=True)


#: Clone instructions point at the new project; the credit below stays upstream.
CLONE_URL = "https://github.com/AlmunharifHamoudi/zerospecter.git"


def rewrite(text: str, display: str, package: str, env: str) -> str:
    """Substitute the three name shapes, leaving the upstream credit alone."""
    text = text.replace(CLONE_URL, f"https://github.com/OWNER/{package}.git")
    masked: dict[str, str] = {}
    for index, token in enumerate(PROTECTED):
        placeholder = f"\x00UPSTREAM{index}\x00"
        masked[placeholder] = token
        text = text.replace(token, placeholder)
    text = text.replace(OLD_ENV, env)
    text = text.replace(OLD_DISPLAY, display)
    text = text.replace(OLD_PACKAGE, package)
    for placeholder, token in masked.items():
        text = text.replace(placeholder, token)
    return text


def rename_files(dest: Path, display: str, package: str, env: str) -> list[tuple[str, str]]:
    """Rename files and directories whose own name carries the old one."""
    renamed: list[tuple[str, str]] = []
    for path in sorted(dest.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        new_name = path.name.replace(OLD_PACKAGE, package).replace(OLD_DISPLAY, display)
        if new_name != path.name:
            target = path.with_name(new_name)
            path.rename(target)
            renamed.append((str(path.relative_to(dest)), str(target.relative_to(dest))))
    return renamed


NOTICE = """{display}

This project is derived from ZeroSpecter, MIT licensed, by AlmunharifHamoudi.
Upstream: https://github.com/AlmunharifHamoudi/zerospecter

The original MIT grant in LICENSE is kept verbatim.
"""


def write_credits(dest: Path, display: str) -> None:
    """Keep the upstream attribution in a file of its own, and in the README."""
    notice = dest / "NOTICE"
    notice.write_text(NOTICE.format(display=display), encoding="utf-8")
    readme = dest / "README.md"
    if not readme.exists():
        return
    text = readme.read_text(encoding="utf-8")
    if "AlmunharifHamoudi/zerospecter" in text:
        return
    credit = (
        "\n---\n\n## Upstream\n\n"
        "Derived from **ZeroSpecter** by AlmunharifHamoudi, MIT licensed: "
        "<https://github.com/AlmunharifHamoudi/zerospecter>. "
        "The original licence text in `LICENSE` is kept as it was.\n"
    )
    readme.write_text(text.rstrip() + "\n" + credit, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rename the project.")
    parser.add_argument("--name", required=True, help='new name, e.g. "Specter Scan"')
    parser.add_argument("--dest", help="where to write the renamed copy (default: ../<package>)")
    parser.add_argument(
        "--apply", action="store_true", help="rename this working tree in place instead of a copy"
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    display, package, env = derive(args.name)
    if package == OLD_PACKAGE:
        raise SystemExit("that is already the current name")

    root = Path(__file__).resolve().parents[1]
    if args.apply:
        dest = root
        package_dir = root / OLD_PACKAGE
        if not package_dir.is_dir():
            raise SystemExit(f"{package_dir} is not the package directory any more")
        package_dir.rename(root / package)
    else:
        dest = Path(args.dest or root.parent / package).expanduser().resolve()
        if dest.exists():
            shutil.rmtree(dest)
        copy_tree(root, dest)
        (dest / OLD_PACKAGE).rename(dest / package)

    changed: list[tuple[str, int]] = []
    for path in sorted(dest.rglob("*")):
        if not path.is_file() or not is_text(path):
            continue
        if path.name in SKIP_FILES:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        try:
            original = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        updated = rewrite(original, display, package, env)
        if updated != original:
            path.write_text(updated, encoding="utf-8")
            changed.append((str(path.relative_to(dest)), original.count(OLD_PACKAGE) + original.count(OLD_DISPLAY)))

    renamed = rename_files(dest, display, package, env)
    write_credits(dest, display)

    leftovers: list[tuple[str, int]] = []
    for path in sorted(dest.rglob("*")):
        if not path.is_file() or not is_text(path):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        hits = text.count(OLD_PACKAGE) + text.count(OLD_DISPLAY) + text.count(OLD_ENV)
        if hits:
            leftovers.append((str(path.relative_to(dest)), hits))

    if not args.quiet:
        print(f"name      {display}")
        print(f"package   {package}")
        print(f"env       {env}_*")
        print(f"target    {dest}{' (in place)' if args.apply else ' (copy)'}")
        print(f"files     {len(changed)} rewritten, {len(renamed)} renamed")
        for old, new in renamed:
            print(f"  renamed {old} -> {new}")
        print(f"leftovers {len(leftovers)} file(s) still mention the old name")
        for name, hits in leftovers:
            print(f"  {name}: {hits}")
        print("\nnext: cd " + str(dest) + " && python3 -m pytest -q")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
