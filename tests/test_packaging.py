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
"""Packaging and the entrypoint: what the container runs.

The Dockerfile runs ``gunicorn ... cloudgauge:app``. These tests start fresh
interpreters, so nothing imported by other tests hides an import-time effect:

- importing any ``app`` module does no I/O, and the core modules don't load Flask;
- ``cloudgauge.py`` builds the app when imported, and fails fast without its configuration;
- the container command (gunicorn via /bin/sh) serves the shim over real HTTP;
- ``python run.py`` serves the app locally in the development profile;
- the templates ship inside the package.
"""
import contextlib
import functools
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest
from jinja2 import PackageLoader

from app import create_app
from app.reporting.html_report import report_environment
from helpers import make_settings

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMPLATES = ['_design.css', '_logo.html', 'history.html', 'index.html', 'report/_macros.html', 'report/_scorecard.html', 'report/_script.js', 'report/_styles.css',
             'report/report.html', 'scan_not_queued.html', 'scan_running.html', 'status.html']
WEB_MODULES = ['app.extensions', 'app.identity', 'app.routes', 'app.routes.api', 'app.routes.guards', 'app.routes.ui', 'app.routes.worker']

# Makes any network connection or GCP client creation raise.
TRAPS = '''
import socket

def _trap(*args, **kwargs):
    raise AssertionError("I/O at import time")

socket.socket.connect = socket.create_connection = socket.getaddrinfo = _trap
import google.auth
from google.cloud import asset_v1, storage, tasks_v2
from googleapiclient import discovery
google.auth.default = discovery.build = _trap
storage.Client = tasks_v2.CloudTasksClient = asset_v1.AssetServiceClient = _trap
'''

IMPORT_EVERY_MODULE = TRAPS + f'''
import importlib, json, logging, pathlib, sys
root_handlers = list(logging.getLogger().handlers)
web = {WEB_MODULES!r}
names = sorted(".".join(path.with_suffix("").parts).removesuffix(".__init__") for path in pathlib.Path("app").rglob("*.py"))
for name in names:
    if name not in web:
        importlib.import_module(name)
assert "flask" not in sys.modules, "a core module imported Flask"
for name in web:
    importlib.import_module(name)
from app.services import gcp
assert gcp._storage_client is None and gcp._tasks_client is None, "a GCP client was created"
assert logging.getLogger().handlers == root_handlers, "logging was configured at import time"
print(json.dumps(names))
'''


def run_python(code, **env):
    """Runs ``code`` in a fresh interpreter from the repo root, with only ``env`` set among the app's variables."""
    base_env = {name: os.environ[name] for name in ('PATH', 'HOME', 'SYSTEMROOT') if name in os.environ}
    result = subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True, text=True, encoding='utf-8',
                            timeout=120, env={**base_env, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONIOENCODING': 'utf-8', **env})
    assert result.returncode == 0, f'exit {result.returncode}\n--- stdout\n{result.stdout}\n--- stderr\n{result.stderr}'
    return result.stdout.strip().splitlines()[-1]


def test_importing_app_modules_has_no_side_effects():
    modules = json.loads(run_python(IMPORT_EVERY_MODULE))
    for name in ('app', 'app.config', 'app.checks.runner', 'app.reporting.html_report', 'app.scan_job', *WEB_MODULES):
        assert name in modules


def test_shim_builds_the_app_in_the_testing_profile():
    code = 'import json, cloudgauge\nprint(json.dumps(sorted([r.rule, sorted(r.methods), r.endpoint] for r in cloudgauge.app.url_map.iter_rules())))'
    rules = json.loads(run_python(code, CLOUDGAUGE_ENV='testing'))
    expected = sorted([rule.rule, sorted(rule.methods), rule.endpoint] for rule in create_app(make_settings()).url_map.iter_rules())
    assert rules == expected
    assert len(rules) == 17  # 16 routes and static (v17: + /history/<scope>/<scope_id> and /scheduled-scan)


def test_shim_fails_fast_without_configuration():
    """A revision deployed without its environment fails at import, before any GCP call (the traps would raise)."""
    code = TRAPS + '''
try:
    import cloudgauge
except RuntimeError as error:
    print(f"RuntimeError: {error}")
'''
    assert run_python(code) == ('RuntimeError: FATAL: Missing required environment variables: '
                                'PROJECT_ID, LOCATION, TASK_QUEUE, RESULTS_BUCKET, SERVICE_ACCOUNT_EMAIL')


def test_templates_ship_inside_the_package():
    def visible(names):
        return sorted(name for name in names if not name.rsplit('/', 1)[-1].startswith('.'))

    assert visible(PackageLoader('app', 'templates').list_templates()) == TEMPLATES
    assert visible(create_app(make_settings()).jinja_loader.list_templates()) == TEMPLATES
    for name in TEMPLATES:
        report_environment().get_template(name)  # compiles


# --- Serving: the container command (gunicorn) and run.py (development) ---

NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http(method, url, data=None, content_type=None):
    """Returns ``(status, content type, body)``; HTTP errors are returned, not raised."""
    request = urllib.request.Request(url, data=data, method=method, headers={'Content-Type': content_type} if content_type else {})
    try:
        with NO_PROXY.open(request, timeout=10) as response:
            return response.status, response.headers['Content-Type'], response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.headers['Content-Type'], error.read().decode()


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def serving(command, port, **env):
    """Runs ``command`` from the repo root with only ``env`` (plus PATH/HOME) set.

    Yields ``(base URL, server)`` once ``GET /`` answers on 127.0.0.1:``port``;
    afterwards ``server.output`` holds everything the server printed.
    """
    base_env = {name: os.environ[name] for name in ('PATH', 'HOME') if name in os.environ}
    server = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                              env={**base_env, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONIOENCODING': 'utf-8', **env})
    base = f'http://127.0.0.1:{port}'
    try:
        deadline = time.monotonic() + 90
        while True:
            if server.poll() is not None:
                pytest.fail(f'{command} exited with {server.returncode}:\n{server.communicate()[0]}')
            try:
                http('GET', f'{base}/')
                break
            except (urllib.error.URLError, OSError):
                if time.monotonic() > deadline:
                    pytest.fail(f'{command} did not start within 90 seconds')
                time.sleep(0.25)
        yield base, server
    finally:
        server.terminate()
        server.output = server.communicate(timeout=30)[0]


def assert_serves_the_app(base):
    """Requests that need no GCP call: the UI page and the routes' input validation."""
    status, content_type, body = http('GET', f'{base}/')
    assert (status, content_type) == (200, 'text/html; charset=utf-8')
    assert 'fetch(`/api/list-resources?scope=${selectedScope}`)' in body
    assert http('GET', f'{base}/api/list-resources') == (400, 'application/json', '{"error":"Scope parameter is required"}\n')
    assert http('POST', f'{base}/scan', b'scope=project&scope_id=', 'application/x-www-form-urlencoded') \
        == (400, 'text/html; charset=utf-8', 'scope_id is required.')
    assert http('POST', f'{base}/run-scan', b'{"scope": ', 'application/json')[0] == 400
    assert http('GET', f'{base}/api/get-summary')[0] == 405
    assert http('GET', f'{base}/no-such-page')[0] == 404


def dockerfile_lines(instruction):
    return [line.removeprefix(f'{instruction} ') for line in (ROOT / 'Dockerfile').read_text().splitlines()
            if line.startswith(f'{instruction} ')]


CONTAINER_COMMAND = 'exec gunicorn --bind :$PORT --workers 1 --threads 8 --timeout 0 cloudgauge:app'


def test_dockerfile_command():
    """Shell-form CMD so Cloud Run's $PORT is honored; ``exec`` makes gunicorn PID 1, so it gets SIGTERM."""
    assert dockerfile_lines('CMD') == [CONTAINER_COMMAND]
    assert dockerfile_lines('ENTRYPOINT') == []  # `docker run IMAGE <command>` and Dockerfile.test can replace it
    dockerfile = (ROOT / 'Dockerfile').read_text()
    assert 'PORT=8080' in dockerfile  # the default for `docker run` without -e PORT (Cloud Run always sets it)
    assert 'COPY app ./app' in dockerfile and 'COPY cloudgauge.py .' in dockerfile and 'COPY VERSION .' in dockerfile  # v20
    assert 'COPY . .' not in dockerfile  # tests, run.py, and dev files stay out of the image
    assert '\nUSER cloudgauge\n' in dockerfile


def test_container_command_serves_the_shim():
    """The Dockerfile's CMD, run by /bin/sh as in the container, in the testing profile.

    The only change is the bind address: 127.0.0.1:$PORT instead of all interfaces.
    """
    pytest.importorskip('gunicorn')
    command = CONTAINER_COMMAND.replace('--bind :$PORT', '--bind 127.0.0.1:$PORT') \
                               .replace('exec gunicorn', f'exec {sys.executable} -m gunicorn')
    port = free_port()
    with serving(['/bin/sh', '-c', command], port, PORT=str(port), CLOUDGAUGE_ENV='testing') as (base, server):
        assert_serves_the_app(base)
    assert 'Booting worker' in server.output, server.output
    assert f'Listening at: http://127.0.0.1:{port}' in server.output  # $PORT was expanded
    assert f'[{server.pid}] [INFO] Starting gunicorn' in server.output  # exec: gunicorn replaced the shell


# --- run.py ---

RUN_PY_CALLS = TRAPS + '''
import json, flask
calls = []
flask.Flask.run = lambda self, **kwargs: calls.append([self.config["CLOUDGAUGE_PROFILE"], kwargs])
import run
assert calls == [] and not hasattr(run, "app"), "importing run.py built or started the app"
run.main()
print(json.dumps(calls))
'''


@pytest.mark.parametrize('env, expected', [
    ({}, ['development', {'host': '127.0.0.1', 'port': 8080, 'debug': True}]),
    ({'HOST': '0.0.0.0', 'PORT': '9000', 'FLASK_DEBUG': '0'}, ['development', {'host': '0.0.0.0', 'port': 9000, 'debug': False}]),
    ({'CLOUDGAUGE_ENV': 'testing', 'FLASK_DEBUG': 'false'}, ['testing', {'host': '127.0.0.1', 'port': 8080, 'debug': False}]),
])
def test_run_py_configuration(env, expected):
    """Importing run.py does nothing; main() builds the app (development profile by default) without any
    GCP call (the traps would raise) and serves it on localhost with the debugger, unless configured otherwise."""
    assert json.loads(run_python(RUN_PY_CALLS, **env)) == [expected]


def test_run_py_serves_the_app_without_gcp_configuration():
    """``python run.py`` with no GCP variables at all: the development server starts and serves the UI."""
    port = free_port()
    with serving([sys.executable, 'run.py'], port, PORT=str(port), FLASK_DEBUG='0') as (base, server):
        assert_serves_the_app(base)
    assert "CloudGauge 'development' profile: skipping startup checks" in server.output, server.output
    assert f'Running on http://127.0.0.1:{port}' in server.output


# --- Container files ---

def requirement_lines(name):
    return [line.split('#')[0].strip() for line in (ROOT / name).read_text().splitlines()
            if line.split('#')[0].strip()]


def test_requirements_are_pinned_and_use_google_genai():
    requirements = requirement_lines('requirements.txt')
    assert all('==' in line for line in requirements), requirements
    names = {line.split('==')[0].lower() for line in requirements}
    assert {'flask', 'gunicorn', 'google-genai', 'google-cloud-storage', 'google-cloud-tasks'} <= names
    assert 'google-cloud-aiplatform' not in names  # vertexai.generative_models is deprecated
    # Test and lint tools are dev-only.
    dev = requirement_lines('requirements-dev.txt')
    assert dev[0] == '-r requirements.txt'
    dev_names = {line.split('==')[0].lower() for line in dev[1:]}
    assert {'pytest', 'ruff'} <= dev_names and not dev_names & names


def ignore_patterns(name):
    return {line.strip() for line in (ROOT / name).read_text().splitlines() if line.strip() and not line.startswith('#')}


def test_build_contexts():
    """The app image's context leaves out VCS, caches, venvs, tests and tools; the test image's keeps tests/ and tools/."""
    app_context = ignore_patterns('.dockerignore')
    assert {'.git/', '.venv/', '**/__pycache__/', 'tests/', 'tools/', 'run.py'} <= app_context
    for needed in ('app/', 'app', 'cloudgauge.py', 'requirements.txt', 'Dockerfile', 'VERSION'):
        assert needed not in app_context
    test_context = ignore_patterns('Dockerfile.test.dockerignore')
    assert {'.git/', '.venv/', '**/__pycache__/'} <= test_context
    for needed in ('tests/', 'tools/', 'run.py', 'pytest.ini', 'requirements-dev.txt', 'Dockerfile',
                   '.dockerignore', 'Dockerfile.test.dockerignore'):
        assert needed not in test_context
    assert 'COPY tools ./tools' in (ROOT / 'Dockerfile.test').read_text()  # test_synthetic.py imports the harness
    # The release notes reach the test image alone: test_the_release_is_the_newest_entry_of_the_release_notes reads them.
    assert '!RELEASE_NOTES.md' in test_context and '*.md' in app_context and '!RELEASE_NOTES.md' not in app_context
    assert ' RELEASE_NOTES.md ./' in (ROOT / 'Dockerfile.test').read_text() and 'RELEASE_NOTES' not in (ROOT / 'Dockerfile').read_text()


def test_every_asset_a_test_reads_reaches_the_test_image():
    """A test that reads a file under assets/ (test_design.py pins the inlined logo to the icon and logo files, v20.0.1)
    needs that file copied into the test image and let through its build context, or the suite that runs inside the
    image fails at collection — as the first Cloud Build of the v20.0.1 tag did. The application image stays as it is:
    only the two data files ship (v18.1), and the templates hold the logo's SVG themselves."""
    referenced = set()
    for test in (ROOT / 'tests').glob('*.py'):
        if test.name == 'test_packaging.py':
            continue  # this file names the patterns, not files it reads
        source = test.read_text(encoding='utf-8')
        referenced |= set(re.findall(r"ASSETS / '([^']+)'", source)) | set(re.findall(r"\bassets/([\w.-]+\.\w+)", source))
    assert {'cloudgauge_icon.svg', 'cloudgauge_logo.svg'} <= referenced
    copied = ' '.join(line for name in ('Dockerfile', 'Dockerfile.test') for line in (ROOT / name).read_text().splitlines() if line.startswith('COPY '))
    test_context, app_context = ignore_patterns('Dockerfile.test.dockerignore'), ignore_patterns('.dockerignore')
    for name in sorted(referenced):
        assert f'assets/{name}' in copied, name  # into the application image (the data files) or the test image (the logo)
        assert f'!assets/{name}' in test_context, name
    assert {line for line in app_context if line.startswith('!assets/')} == {'!assets/gcp_best_practices.csv', '!assets/cloud_armor_rulesets.json', '!assets/gke_release_schedule.json'}  # v20.5: the release schedule


# ---- The test image's file set, modelled from the two Dockerfiles and their ignore files, so a test that reads a file the
# ---- image lacks fails here, in the repository run, and not at collection inside the image (v20.0.1's tag, then main after #33).

def ignore_rules(name):
    """``[(negated, regex)]`` in file order: Docker's matching — ``*`` and ``?`` stay within one path segment, ``**`` crosses
    them, a trailing ``/`` means the directory and everything below, the last matching rule decides."""
    rules = []
    for pattern in (line.strip() for line in (ROOT / name).read_text(encoding='utf-8').splitlines()):
        if not pattern or pattern.startswith('#'):
            continue
        negated, pattern = pattern.startswith('!'), pattern.lstrip('!').rstrip('/')
        regex = ''.join('.*' if part == '**' else re.escape(part).replace(r'\*', '[^/]*').replace(r'\?', '[^/]') for part in re.split(r'(\*\*)', pattern))
        rules.append((negated, re.compile(f'^{regex}(/.*)?$')))
    return rules


def excluded_from_context(path, rules):
    verdict = False
    for negated, regex in rules:
        if regex.match(path):
            verdict = not negated
    return verdict


def in_test_image(path):
    """Whether ``path`` (relative to the repository) is in the test image: copied by Dockerfile (the application image,
    under .dockerignore) or by Dockerfile.test (under Dockerfile.test.dockerignore), as a file or inside a directory."""
    for dockerfile, ignore in (('Dockerfile', '.dockerignore'), ('Dockerfile.test', 'Dockerfile.test.dockerignore')):
        rules = ignore_rules(ignore)
        for line in (ROOT / dockerfile).read_text(encoding='utf-8').splitlines():
            if not line.startswith('COPY '):
                continue
            for source in line.split()[1:-1]:
                source = source.rstrip('/')
                if (path == source or path.startswith(source + '/')) and not excluded_from_context(path, rules):
                    return True
    return False


def files_tests_read_at_import():
    """The repository files the test modules read while being imported — ``NAME = (ROOT / 'a' / 'b').read_text(...)`` at
    module level, with the module's own path aliases (``TEMPLATES = ROOT / 'app' / 'templates'``) resolved."""
    chain = r"(?:[A-Z_][A-Z0-9_]*(?:\.parent)*)(?: / '[^']+')*"
    found = {}
    for test in sorted((ROOT / 'tests').glob('*.py')):
        source = test.read_text(encoding='utf-8').replace('pathlib.Path(__file__).resolve().parent.parent', 'ROOT')  # the idiom for ROOT itself
        aliases = {'ROOT': ROOT}
        for name, expression in re.findall(rf"^([A-Z_][A-Z0-9_]*) = ({chain})$", source, re.M):
            base, *rest = expression.split(' / ')
            value = aliases.get(base.split('.')[0])
            if value is None:
                continue
            value = functools.reduce(lambda p, _: p.parent, base.split('.')[1:], value)
            for segment in rest:
                value = value / segment.strip("'")
            aliases[name] = value
        for expression in re.findall(rf"^[A-Z_][A-Z0-9_]* = \(?({chain})\)?\.read_(?:text|bytes)\(", source, re.M):
            base, *rest = expression.split(' / ')
            value = aliases.get(base.split('.')[0])
            if value is None:
                continue
            value = functools.reduce(lambda p, _: p.parent, base.split('.')[1:], value)
            for segment in rest:
                value = value / segment.strip("'")
            found[value.relative_to(ROOT).as_posix()] = test.name
    return found


def test_the_file_set_model_reads_the_ignore_files_as_docker_does():
    assert in_test_image('app/templates/_design.css') and in_test_image('docs/decisions.md') and in_test_image('README.md')
    assert in_test_image('assets/cloudgauge_icon.svg') and in_test_image('.github/pull_request_template.md')
    assert not in_test_image('.github/workflows/ci.yml') and not in_test_image('assets/cloudgauge_logo.png') and not in_test_image('CONTRIBUTING.md')
    assert not in_test_image('terraform/.terraform/providers') and not in_test_image('tests/__pycache__/x.pyc')


def test_every_file_a_test_reads_at_import_is_in_the_test_image():
    """The suite runs inside the test image (cloudbuild.yaml, CI's docker job); a module-level read of a file the image
    does not carry breaks collection there and nowhere else — twice now. Every such file must be copied in, or the read
    moved behind a skip (as test_release_tooling.py does for .github/workflows)."""
    reads = files_tests_read_at_import()
    assert {'docs/decisions.md', '.github/pull_request_template.md', 'app/templates/_design.css', 'assets/cloudgauge_icon.svg'} <= set(reads)
    missing = sorted(f'{path} ({test})' for path, test in reads.items() if not (ROOT / path).is_file() or not in_test_image(path))
    assert missing == [], 'read at import by a test but not in the test image: ' + ', '.join(missing)


def test_app_needs_neither_vertexai_nor_aiplatform():
    """With both made unimportable, every module imports and the app builds."""
    code = '''
import sys
sys.modules["vertexai"] = sys.modules["google.cloud.aiplatform"] = None
''' + IMPORT_EVERY_MODULE + '''
import cloudgauge
print("ok")
'''
    assert run_python(code, CLOUDGAUGE_ENV='testing') == 'ok'


def test_the_release_is_the_newest_entry_of_the_release_notes():
    """``app.config.VERSION`` is what the report's footer shows and what every scan summary records, so that the next
    scan can tell a check new to the release from one that had nothing to check (app.reporting.changes): it must be
    bumped with each release, and the release notes are where a release is declared (``## v15.5 — …``, newest first).
    Since v20 the number is read from the ``VERSION`` file at the repository root — the one place it is written.
    Nothing at runtime reads the notes, so a checkout without them (a fork that keeps only the code) loses nothing
    but this guard: the test skips rather than fails."""
    from app.config import VERSION, VERSION_FILE
    assert VERSION_FILE == ROOT / 'VERSION' and VERSION_FILE.read_text(encoding='utf-8') == f'{VERSION}\n'  # one line, newline-terminated
    notes = ROOT / 'RELEASE_NOTES.md'
    if not notes.exists():
        pytest.skip('RELEASE_NOTES.md is not in this checkout; the release guard needs it (the app does not)')
    text = notes.read_text()
    headings = re.findall(r'^## v(\S+) — ', text, re.M)
    assert headings[0] == VERSION, f'app.config.VERSION is {VERSION!r}; the newest release note is v{headings[0]}'
    assert re.fullmatch(r'\d+(\.\d+)*(-rc\.\d+)?', VERSION)  # as the tag names it, without the "v"; a release candidate is 20.0.0-rc.1 (v20)
    assert f'`v5` … `v{VERSION}`' in text  # the intro's tag range


# --- v18.8.1: the public-repository guardrail --------------------------------------------------------------------------

# Patterns that must never reach the repository: Google-internal shortlinks, hostnames and analytics system names. The repository is
# public; internal references belong in internal documents. ``git ls-files`` is the authority on what is in it.
INTERNAL_PATTERNS = {
    'internal shortlink': re.compile(r'(?<![\w/.-])go/[A-Za-z][\w-]*'),
    'internal hostname': re.compile(r'[\w.-]*\.corp\.google\.com'),
    'internal analytics system': re.compile(r'\b(?:concord|cloudmill|plx)\b', re.I),
}
TEXT_SUFFIXES = {'.py', '.md', '.txt', '.tf', '.tfvars', '.example', '.sh', '.yaml', '.yml', '.json', '.html', '.css', '.js', '.csv', '.cfg', '.toml', '.ini', ''}


SKIPPED_DIRS = {'.git', '.venv', 'venv', '__pycache__', 'node_modules', '.pytest_cache', '.ruff_cache', '.terraform'}


def repository_files():
    """The repository's files, relative to ROOT: ``git ls-files`` in a checkout, a walk of the tree where git is absent (the image)."""
    try:
        listed = subprocess.run(['git', 'ls-files'], cwd=ROOT, capture_output=True, text=True)
        if listed.returncode == 0 and listed.stdout.strip():
            return listed.stdout.split()
    except OSError:
        pass
    found = []
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [d for d in subdirectories if d not in SKIPPED_DIRS]
        found += [str((pathlib.Path(directory) / f).relative_to(ROOT)) for f in files]
    return found


def test_no_internal_reference_is_in_the_repository():
    offences = []
    for name in repository_files():
        path = ROOT / name
        if path.suffix not in TEXT_SUFFIXES or not path.is_file():
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            for what, pattern in INTERNAL_PATTERNS.items():
                if pattern.search(line) and name != 'tests/test_packaging.py':
                    offences.append(f'{name}:{line_number}: {what}: {line.strip()[:120]}')
    assert offences == [], 'the repository is public; move these to an internal document:\n' + '\n'.join(offences)


# v20 (plan item A5): the frozen copies of the pre-refactor application (``tests/legacy/``) and the fixtures built on them
# are gone; the route, worker and report tests pin the contract themselves. Nothing may grow back onto them.
FROZEN_MODULE_TERMS = ('cloudgauge_legacy', 'cloudgauge_beta_v1', 'tests/legacy', 'legacy_client', 'legacy_import', 'beta_import')
# Where a term may still appear: this module (the terms themselves) and the release notes (history).
FROZEN_MODULE_TERM_ALLOWANCES = {
    *(('tests/test_packaging.py', term) for term in FROZEN_MODULE_TERMS),
    *(('RELEASE_NOTES.md', term) for term in FROZEN_MODULE_TERMS),
}


def test_nothing_refers_to_the_frozen_modules():
    offences = []
    for name in repository_files():
        path = ROOT / name
        if path.suffix not in TEXT_SUFFIXES or not path.is_file():
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            for term in FROZEN_MODULE_TERMS:
                if term in line and (name, term) not in FROZEN_MODULE_TERM_ALLOWANCES:
                    offences.append(f'{name}:{line_number}: {term}: {line.strip()[:120]}')
    assert not (ROOT / 'tests' / 'legacy').exists()
    assert offences == [], 'the frozen pre-refactor modules were removed in v20; the tests pin the contract:\n' + '\n'.join(offences)
