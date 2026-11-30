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

"""The architecture decision log (docs/decisions.md) keeps its shape.

One record per durable choice since v5, numbered without gaps, each with the five
paragraphs the development guide asks for, a status from the fixed set, and a row in
the index whose link reaches the record. A superseded record names a record that
exists. The guide and the pull request template point at the log, so the practice
survives the people who started it.
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOG = (ROOT / 'docs' / 'decisions.md').read_text(encoding='utf-8')
GUIDE = (ROOT / 'docs' / 'development.md').read_text(encoding='utf-8')
TEMPLATE = (ROOT / '.github' / 'pull_request_template.md').read_text(encoding='utf-8')
README = (ROOT / 'README.md').read_text(encoding='utf-8')

HEADING = re.compile(r'^## ADR-(\d{3}) — (.+?) \((v[\w.-]+)\)$', re.M)
STATUS = re.compile(r'^\*\*Status:\*\* (Accepted|Superseded by ADR-(\d{3})|Deprecated) · \*\*Since:\*\* (v[\w.-]+), (\d{4}-\d{2}-\d{2})$', re.M)
PARAGRAPHS = ('Context', 'Decision', 'Alternatives', 'Consequences', 'References')
INDEX_ROW = re.compile(r'^\| \[ADR-(\d{3})\]\(#([\w-]+)\) \| (.+?) \| (v[\w.-]+) \| (Accepted|Superseded by ADR-\d{3}|Deprecated) \|$', re.M)


def slug(heading):
    """GitHub's anchor for a heading: lower-case, punctuation dropped, spaces to hyphens (an em dash leaves a double hyphen)."""
    text = heading.lower()
    text = re.sub(r'[^\w\- ]', '', text)
    return text.replace(' ', '-')


def records():
    """``[(number, title, version, body)]`` in file order; the body runs to the next record or the end."""
    matches = list(HEADING.finditer(LOG))
    out = []
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(LOG)
        out.append((int(match.group(1)), match.group(2), match.group(3), LOG[match.end():end]))
    return out


def test_the_log_opens_with_its_purpose_and_an_index():
    assert LOG.startswith('# Architecture decision records\n')
    assert '## Index' in LOG and LOG.index('## Index') < LOG.index('## ADR-001')
    assert 'docs/development.md' in LOG or 'development.md' in LOG  # how to add one


def test_records_are_numbered_without_gaps_and_in_order():
    numbers = [number for number, *_ in records()]
    assert numbers and numbers == list(range(1, len(numbers) + 1)), numbers


def test_every_record_has_its_status_line_and_five_paragraphs():
    for number, title, version, body in records():
        status = STATUS.search(body)
        assert status, f'ADR-{number:03d}: no status line'
        assert body.index(status.group(0)) < 4, f'ADR-{number:03d}: the status line comes first'
        assert status.group(3) == version, f'ADR-{number:03d}: Since {status.group(3)} vs heading {version}'
        positions = [body.find(f'**{name}.**') for name in PARAGRAPHS]
        assert all(p >= 0 for p in positions), f'ADR-{number:03d}: missing {[n for n, p in zip(PARAGRAPHS, positions) if p < 0]}'
        assert positions == sorted(positions), f'ADR-{number:03d}: paragraphs out of order'
        assert len(body.split()) >= 60, f'ADR-{number:03d}: too thin to be a record'


def test_a_superseded_record_names_one_that_exists_and_is_newer():
    numbers = {number for number, *_ in records()}
    for number, title, version, body in records():
        match = STATUS.search(body)
        if match.group(2):
            successor = int(match.group(2))
            assert successor in numbers and successor > number, f'ADR-{number:03d} superseded by ADR-{successor:03d}'


def test_the_index_lists_every_record_once_with_a_working_link():
    rows = INDEX_ROW.findall(LOG)
    assert [int(number) for number, *_ in rows] == [number for number, *_ in records()]
    for (number, anchor, title, version, status), (_, heading_title, heading_version, body) in zip(rows, records()):
        assert anchor == slug(f'ADR-{number} — {heading_title} ({heading_version})'), f'ADR-{number}: index link'
        assert title == heading_title and version == heading_version, f'ADR-{number}: index row vs heading'
        assert status == STATUS.search(body).group(1), f'ADR-{number}: index status vs record'


def test_the_practice_is_written_where_contributors_look():
    assert '## Recording decisions' in GUIDE and 'docs/decisions.md' in GUIDE.replace('](decisions.md)', '](docs/decisions.md)')
    assert '## Decision record' in TEMPLATE and 'docs/decisions.md' in TEMPLATE
    assert '[docs/decisions.md](docs/decisions.md)' in README


def test_the_log_names_no_internal_thing():
    """The repository is public (test_packaging.py holds the patterns); the log has the same duty and a few of its own."""
    for pattern in (r'\bgo/\w', r'\bb/\d{6,}', r'@google\.com', r'altostrat', r'corp\.google', r'\bplx\b', r'\bmoma\b'):
        assert not re.search(pattern, LOG, re.I), pattern
