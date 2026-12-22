"""Check relative links and heading anchors in the Markdown documentation.

Verifies that every relative link and image in the top-level ``*.md`` files and
in ``docs/*.md`` points at an existing file, and that a ``#fragment`` matches a
heading in the target. External links are not fetched. The dated records under
``docs/dev/`` are link targets only; their own links are not checked.

Usage:
    python scripts/check_doc_links.py
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_LINK = re.compile(r'\]\(([^)\s]+)\)|(?:src|href)="([^"]+)"')
_HEADING = re.compile(r"^#+\s+(.*)$", re.MULTILINE)
_FENCE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
_EXTERNAL = ("http://", "https://", "mailto:")


def _slug(heading: str) -> str:
    """Return the anchor GitHub generates for a heading."""
    text = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return text.replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    text = _FENCE.sub("", path.read_text(encoding="utf-8"))
    return {_slug(match) for match in _HEADING.findall(text)}


def _problems(path: Path) -> list[str]:
    found: list[str] = []
    text = _FENCE.sub("", path.read_text(encoding="utf-8"))
    for match in _LINK.finditer(text):
        target = match.group(1) or match.group(2)
        if target.startswith(_EXTERNAL):
            continue
        file_part, _, fragment = target.partition("#")
        resolved = (path.parent / file_part).resolve() if file_part else path
        name = path.relative_to(ROOT)
        if not resolved.exists():
            found.append(f"{name}: missing target {target}")
        elif fragment and resolved.suffix == ".md" and fragment not in _anchors(resolved):
            found.append(f"{name}: no heading for {target}")
    return found


def main() -> int:
    pages = sorted(ROOT.glob("*.md")) + sorted((ROOT / "docs").glob("*.md"))
    problems = [problem for page in pages for problem in _problems(page)]
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print(f"{len(pages)} pages checked, all relative links resolve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
