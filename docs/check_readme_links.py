#!/usr/bin/env python3
"""Check README links to our own docs against the built HTML.

Usage: python docs/check_readme_links.py [README.md] [docs/_build/html]

Only quark-engine.readthedocs.io links are checked. External links are
someone else's problem (and CI would flake on them anyway).
"""
import re
import sys
from pathlib import Path

# e.g. https://quark-engine.readthedocs.io/en/latest/malware_report.html#brata-...
LINK_RE = re.compile(
    r"quark-engine\.readthedocs\.io/en/[^/\s)\"'<>]+/([A-Za-z0-9_./-]+\.html)"
    r"(?:#([A-Za-z0-9_-]+))?"
)


def main():
    readme = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("README.md")
    build = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("docs/_build/html")

    if not build.is_dir():
        print(f"built docs not found: {build} (run sphinx-build first)")
        return 1

    links = sorted(set(LINK_RE.findall(readme.read_text(encoding="utf-8"))))
    if not links:
        print("no doc links found in README, something is off")
        return 1

    broken = []
    pages = {}  # cache page text, malware_report gets linked a lot
    for page, anchor in links:
        target = build / page
        if not target.is_file():
            broken.append(f"{page}#{anchor}: page not in built docs")
            continue
        if anchor:
            if page not in pages:
                pages[page] = target.read_text(encoding="utf-8", errors="ignore")
            # sphinx puts id="..." on the section heading
            if f'id="{anchor}"' not in pages[page]:
                broken.append(f"{page}#{anchor}: anchor not found in page")

    for b in broken:
        print("broken:", b)
    print(f"checked {len(links)} doc links, {len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
