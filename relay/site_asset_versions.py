#!/usr/bin/env python3
"""Writes the version of each site asset into the pages that use it.

A page names an asset as /assets/<file>?v=<first 12 hex digits of the file's SHA-256>. Both relays keep an asset
for a year in the browser only when the version asked for is the file they are sending, so after editing anything
in site/assets run this and commit the pages with the asset:

    python3 relay/site_asset_versions.py           # rewrite the pages
    python3 relay/site_asset_versions.py --check   # change nothing; exit 1 if a page is out of date

It reads href="/assets/..." and src="/assets/..." in the pages, which is every way they name an asset today.
"""
import hashlib
import pathlib
import re
import sys

SITE = pathlib.Path(__file__).resolve().parent / "site"
REF = re.compile(r'((?:href|src)="/assets/)([^"?#]+)(?:\?v=[^"#]*)?(")')


def main() -> int:
    check = "--check" in sys.argv[1:]
    missing: list[str] = []
    stale: list[str] = []
    found = 0

    def versioned(m: re.Match) -> str:
        nonlocal found
        asset = SITE / "assets" / m.group(2)
        if not asset.is_file():
            missing.append(f"{page.relative_to(SITE)}: no such asset /assets/{m.group(2)}")
            return m.group(0)
        found += 1
        return f"{m.group(1)}{m.group(2)}?v={hashlib.sha256(asset.read_bytes()).hexdigest()[:12]}{m.group(3)}"

    for page in sorted(SITE.rglob("*.html")):
        # Bytes in, bytes out: the pages keep whatever line endings they have.
        before = page.read_bytes().decode("utf-8")
        after = REF.sub(versioned, before)
        if after != before:
            stale.append(f"{page.relative_to(SITE)}: asset versions are out of date")
            if not check:
                page.write_bytes(after.encode("utf-8"))
    if not found:
        missing.append("no asset references found: the pattern no longer matches the pages")
    problems = missing + (stale if check else [])
    for line in problems:
        print(line, file=sys.stderr)
    if check and stale:
        print("run python3 relay/site_asset_versions.py and commit the result", file=sys.stderr)
    if problems:
        return 1
    print(f"{found} asset references {'are current' if check else 'written'}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
