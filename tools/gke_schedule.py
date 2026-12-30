#!/usr/bin/env python3
# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Refresh ``assets/gke_release_schedule.json`` from the official GKE release schedule (v20.5, ADR-067).

    python tools/gke_schedule.py            # fetch the page, rewrite the asset, print what changed
    python tools/gke_schedule.py --check    # exit 1 when the asset differs from the page (nothing written)

The page is a table: per minor version, the availability and auto-upgrade dates on the Rapid, Regular, Stable and Extended
channels, the end of standard support and the end of extended support — day-level near term, a month (``2027-02``) or a
quarter (``2027-Q2``) or ``TBD`` further out, every one of them Google's best-effort prediction. The asset keeps the two support
dates and the Regular availability date per minor, as published, with the day the copy was taken (``as_of``). *GKE Supported
Versions* shows them as context and never lets them drive a status; ``tests/test_gke_versions.py`` fails the suite when the copy is
older than ``MAX_AGE_DAYS`` (``app.checks.gke_versions``), so refreshing it is part of cutting a release (docs/development.md).
A redesign of the page breaks this tool, never a scan.
"""
import argparse
import html
import json
import pathlib
import re
import sys
import urllib.request
from datetime import date

ROOT = pathlib.Path(__file__).resolve().parents[1]
ASSET = ROOT / "assets" / "gke_release_schedule.json"
SOURCE = "https://cloud.google.com/kubernetes-engine/docs/release-schedule"
DATE_TOKEN = re.compile(r"^(\d{4}-\d{2}-\d{2}|\d{4}-\d{2}|\d{4}-Q[1-4]|TBD)$")
# The table's columns after the minor: (available, auto-upgrade) for Rapid, Regular, Stable and Extended, then the two ends.
COLUMNS = ("rapid_available", "rapid_auto_upgrade", "regular_available", "regular_auto_upgrade", "stable_available", "stable_auto_upgrade",
           "extended_available", "extended_auto_upgrade", "end_of_standard_support", "end_of_extended_support")


def cell_text(cell):
    """The date token of a table cell: tags gone (a footnote's ``<sup>`` becomes a separate token), entities decoded."""
    tokens = html.unescape(re.sub(r"<[^>]+>", " ", cell)).split()
    for token in tokens:
        if DATE_TOKEN.match(token):
            return token
    return " ".join(tokens)


def parse_schedule(page):
    """``{minor: {column: value}}`` from the release-schedule page's table (the one whose header names the end of standard support)."""
    anchor = page.find("End of standard support")
    if anchor < 0:
        raise ValueError("the page has no 'End of standard support' column: the table changed shape")
    table = page[page.rfind("<table", 0, anchor):page.find("</table>", anchor)]
    minors = {}
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S):
        cells = [cell_text(c) for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S)]
        if not cells or not re.match(r"^\d+\.\d+$", cells[0]):
            continue
        if len(cells) != len(COLUMNS) + 1:
            raise ValueError(f"minor {cells[0]}: {len(cells) - 1} columns, {len(COLUMNS)} expected — the table changed shape")
        minors[cells[0]] = dict(zip(COLUMNS, cells[1:]))
    if not minors:
        raise ValueError("no minor version row found: the table changed shape")
    return minors


def asset_document(minors, as_of):
    return {"source": SOURCE, "as_of": as_of, "note": "Google's best-effort schedule as published on as_of; a month or quarter is a prediction, TBD is undecided. "
                                                   "Context in GKE Supported Versions, never a status (ADR-067).",
            "minors": {minor: {key: minors[minor][key] for key in ("regular_available", "end_of_standard_support", "end_of_extended_support")} for minor in sorted(minors, key=lambda m: tuple(int(p) for p in m.split(".")))}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="compare the asset with the page and exit 1 when they differ; write nothing")
    parser.add_argument("--source", default=SOURCE)
    args = parser.parse_args(argv)
    with urllib.request.urlopen(args.source, timeout=30) as response:  # noqa: S310 — the documented https URL
        page = response.read().decode("utf-8", errors="replace")
    fresh = asset_document(parse_schedule(page), date.today().isoformat())
    current = json.loads(ASSET.read_text(encoding="utf-8")) if ASSET.exists() else {"minors": {}}
    changed = {minor: (current["minors"].get(minor), fresh["minors"][minor]) for minor in fresh["minors"] if current["minors"].get(minor) != fresh["minors"][minor]}
    gone = sorted(set(current["minors"]) - set(fresh["minors"]))
    for minor, (before, after) in changed.items():
        print(f"{minor}: {before} -> {after}")
    for minor in gone:
        print(f"{minor}: no longer on the page")
    if args.check:
        print("asset matches the page" if not changed and not gone else "asset differs from the page")
        return 1 if changed or gone else 0
    ASSET.write_text(json.dumps(fresh, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {ASSET.relative_to(ROOT)}: {len(fresh['minors'])} minors, as of {fresh['as_of']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
