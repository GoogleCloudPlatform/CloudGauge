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
"""In-memory stand-ins for the GCP clients the app uses. No network, no credentials.

``FakeGcp`` holds one of each and patches them in where the libraries are looked
up at call time; the fixtures in conftest.py re-point what the app binds at
import time (the Gemini client factory).
"""
import copy
import io
import json
import re
import threading
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import quote

from google.api_core.exceptions import AlreadyExists, NotFound, PreconditionFailed
from google.genai import errors as genai_errors

TEST_ENV = {
    'PROJECT_ID': 'test-project',
    'LOCATION': 'us-central1',
    'TASK_QUEUE': 'test-queue',
    'RESULTS_BUCKET': 'test-bucket',
    'SERVICE_ACCOUNT_EMAIL': 'scanner@test-project.iam.gserviceaccount.com',
}
K_SERVICE = 'cloudgauge'  # the Cloud Run service name; Cloud Run sets K_SERVICE
WORKER_URL = 'https://cloudgauge-worker.example'
ORG_ID = '987654321'
ASSET_TYPES = {
    'folders': 'cloudresourcemanager.googleapis.com/Folder',
    'projects': 'cloudresourcemanager.googleapis.com/Project',
}


class FakeBlob:
    def __init__(self, bucket, name):
        self.bucket = bucket
        self.name = name

    def upload_from_string(self, data, content_type=None, if_generation_match=None):
        self.bucket.check()
        if if_generation_match == 0 and self.name in self.bucket.objects:
            raise PreconditionFailed(f'412 object {self.name} already exists')
        self.bucket.objects[self.name] = (data, content_type)
        self.bucket.uploads.append((self.name, data, content_type))

    def download_as_text(self):
        self.bucket.check()
        data, _ = self.bucket.objects[self.name]
        return data.decode() if isinstance(data, bytes) else data

    def exists(self):
        self.bucket.check()
        return self.name in self.bucket.objects

    def delete(self):
        """``blob.delete()`` (v17: the export's staging files once loaded)."""
        self.bucket.check()
        if self.name not in self.bucket.objects:
            raise NotFound(f'404 object {self.name} not found')
        del self.bucket.objects[self.name]
        self.bucket.deleted.append(self.name)

    def _bytes(self):
        data, _ = self.bucket.objects[self.name]
        return data if isinstance(data, bytes) else data.encode()

    def reload(self):
        self.bucket.check()
        if self.name not in self.bucket.objects:
            raise NotFound(f'404 object {self.name} not found')

    @property
    def size(self):
        return len(self._bytes()) if self.name in self.bucket.objects else None

    def open(self, mode='r', chunk_size=None, **kwargs):
        """``blob.open('rb')``: a file over the object's bytes (v16.1: the CSV route streams through it)."""
        assert mode == 'rb', mode
        self.bucket.check()
        self.bucket.opened.append((self.name, chunk_size))
        return io.BytesIO(self._bytes())

    def generate_signed_url(self, **kwargs):
        """Records the request: nothing in the app signs a URL since v16.1 (the status page links the CSV route), and the tests assert so."""
        if self.bucket.signing_error:
            raise self.bucket.signing_error
        self.bucket.signed_url_requests.append((self.name, kwargs))
        # Like google-cloud-storage, which percent-encodes the object name.
        return f'https://storage.example/{self.bucket.name}/{quote(self.name, safe="/~")}?X-Goog-Signature=abc&X-Goog-Expires=3600'

    @property
    def public_url(self):
        return f'https://storage.googleapis.com/{self.bucket.name}/{self.name}'


class FakeBucket:
    """Objects are listed in upload order, so the worker reads findings in the order they were written."""

    def __init__(self, name):
        self.name = name
        self.objects = {}
        self.uploads = []
        self.deleted = []
        self.signed_url_requests = []
        self.opened = []  # (object name, chunk size) of every blob.open() (v16.1: the CSV route)
        self.error = None  # raised by every read/write/list when set
        self.signing_error = None

    def check(self):
        if self.error:
            raise self.error

    def blob(self, name):
        return FakeBlob(self, name)

    def list_blobs(self, prefix=''):
        self.check()
        return [FakeBlob(self, name) for name in list(self.objects) if name.startswith(prefix)]

    def delete_blobs(self, blobs, on_error=None):
        for blob in blobs:
            if self.objects.pop(blob.name, None) is None and on_error is not None:
                on_error(blob)
            self.deleted.append(blob.name)

    def put(self, name, text, content_type='text/plain'):
        self.objects[name] = (text, content_type)

    def status_updates(self, job_id, scope_id):
        """The status documents written for a job, in order, without their timestamps."""
        key = f'{job_id}/{scope_id}_status.json'
        updates = []
        for name, data, content_type in self.uploads:
            if name == key:
                doc = json.loads(data)
                doc.pop('timestamp')
                updates.append((doc, content_type))
        return updates


class FakeStorageClient:
    def __init__(self):
        self.buckets = {}
        self.listings = {}  # project -> what list_buckets() returns (a list, or an exception to raise)
        self.project = None

    def for_project(self, project):
        """``storage.Client(project=...)``: the same buckets; ``list_buckets()`` lists ``project``'s."""
        if project is None:
            return self
        view = copy.copy(self)
        view.project = project
        return view

    def bucket(self, name):
        return self.buckets.setdefault(name, FakeBucket(name))

    def list_buckets(self):
        listing = self.listings.get(self.project, [])
        if isinstance(listing, Exception):
            raise listing
        return list(listing)


class FakeTasksClient:
    """Stands in for ``tasks_v2.CloudTasksClient``.

    ``tasks`` records every ``create_task`` call as ``(parent, task)``. Named
    tasks behave like Cloud Tasks': creating a name that exists (or has already
    run) raises ``AlreadyExists``; ``get_task`` raises ``NotFound`` once a task
    is done. :meth:`drain` plays Cloud Tasks for end-to-end tests: it posts the
    queued tasks to a Flask test client, retrying on 5xx with the retry-count
    header set, until the queue is empty.
    """

    def __init__(self, create_queue_error=None, on_create_queue=None):
        self.tasks = []
        self.queues = []
        self.create_queue_error = create_queue_error
        self.on_create_queue = on_create_queue
        self.pending = []  # tasks not yet delivered by drain(), in creation order
        self.names = set()  # every task name ever created (Cloud Tasks' de-duplication window)
        self.done = set()  # names of delivered tasks (get_task raises NotFound for them)
        self.queue_limits = None  # what get_queue reports; None: the limits the app expects
        self.get_queue_error = None
        self.deliveries = []  # (path, body, retry_count, status_code) for every drain() delivery
        self.create_task_errors = []  # raised by the next create_task attempts, one each, before the call succeeds (v20)
        self.create_task_attempts = 0  # every attempt, including the ones answered from create_task_errors
        self.retries = []  # the ``retry`` each create_task call carried (v20: app.services.tasks.ENQUEUE_RETRY)
        self._lock = threading.Lock()

    def queue_path(self, project, location, queue):
        return f'projects/{project}/locations/{location}/queues/{queue}'

    def create_task(self, parent, task, retry=None, timeout=None):
        """Like the client's: ``retry`` (a ``google.api_core.retry.Retry``) wraps the attempt, so its predicate and
        backoff are what the tests exercise; ``create_task_errors`` are the answers of the first attempts."""
        self.retries.append(retry)
        attempt = retry(self._create_task) if retry is not None else self._create_task
        return attempt(parent, task)

    def _create_task(self, parent, task):
        with self._lock:
            self.create_task_attempts += 1
            if self.create_task_errors:
                raise self.create_task_errors.pop(0)
            name = task.get('name')
            if name:
                if name in self.names:
                    raise AlreadyExists(f'Task {name} already exists')
                self.names.add(name)
            self.tasks.append((parent, task))
            self.pending.append(task)
        return SimpleNamespace(name=name or f'{parent}/tasks/{len(self.tasks)}')

    def get_task(self, name):
        with self._lock:
            if name in self.names and name not in self.done:
                return SimpleNamespace(name=name)
        raise NotFound(f'Task {name} not found')

    def create_queue(self, parent, queue):
        self.queues.append((parent, queue))
        if self.on_create_queue:
            self.on_create_queue()
        if self.create_queue_error:
            raise self.create_queue_error

    def get_queue(self, name):
        if self.get_queue_error:
            raise self.get_queue_error
        limits = self.queue_limits or {'max_concurrent_dispatches': 25, 'max_attempts': 3,
                                       'min_backoff_seconds': 30, 'max_backoff_seconds': 600}
        return SimpleNamespace(
            name=name,
            rate_limits=SimpleNamespace(max_concurrent_dispatches=limits['max_concurrent_dispatches']),
            retry_config=SimpleNamespace(max_attempts=limits['max_attempts'],
                                         min_backoff=timedelta(seconds=limits['min_backoff_seconds']),
                                         max_backoff=timedelta(seconds=limits['max_backoff_seconds'])))

    def task_ids(self):
        """The IDs (last path segment) of every named task created, in order."""
        return [task['name'].rsplit('/', 1)[-1] for _, task in self.tasks if task.get('name')]

    def drain(self, client, max_attempts=3, skip_scheduled=False, max_deliveries=10000):
        """Delivers the pending tasks to ``client`` (a Flask test client) until none are left.

        A task answered with a 5xx is retried up to ``max_attempts`` times with
        the ``X-CloudTasks-TaskRetryCount`` header, like Cloud Tasks does.
        ``skip_scheduled`` leaves tasks with a ``schedule_time`` in the queue
        (to test what happens while a sweep is still in the future).
        Returns the number of deliveries made.
        """
        deliveries = 0
        while deliveries < max_deliveries:
            with self._lock:
                index = next((i for i, task in enumerate(self.pending)
                              if not (skip_scheduled and task.get('schedule_time'))), None)
                if index is None:
                    return deliveries
                task = self.pending.pop(index)
            request = task['http_request']
            path = request['url'].split('/', 3)[-1]
            body = json.loads(request['body'])
            for retry_count in range(max_attempts):
                response = client.post(f'/{path}', json=body, headers={'X-CloudTasks-TaskRetryCount': str(retry_count)})
                self.deliveries.append((f'/{path}', body, retry_count, response.status_code))
                deliveries += 1
                if response.status_code < 500:
                    break
            with self._lock:
                if task.get('name'):
                    self.done.add(task['name'])
        raise AssertionError(f'drain() made {max_deliveries} deliveries without emptying the queue')


class FakeCredentials:
    token = 'fake-access-token'

    def refresh(self, request):
        pass


def _execute(result):
    """A request object whose execute() returns (or raises) ``result``."""
    def execute():
        if isinstance(result, Exception):
            raise result
        return result
    return SimpleNamespace(execute=execute)


class FakeDiscovery:
    """Replaces ``googleapiclient.discovery.build`` for the Cloud Run and Resource Manager calls."""

    def __init__(self, worker_url=WORKER_URL, org_id=ORG_ID):
        self.worker_url = worker_url  # None: the Cloud Run API response has no URL
        self.ancestry = {'ancestor': [{'resourceId': {'type': 'project', 'id': TEST_ENV['PROJECT_ID']}},
                                      {'resourceId': {'type': 'organization', 'id': org_id}}]}
        self.ancestry_error = None  # raised by getAncestry().execute() when set
        self.calls = []  # (serviceName, version) of every build()
        self.run_services = []  # the Cloud Run services looked up (full resource names)
        self.apis = {}  # serviceName -> the client that build() returns for other APIs (set by tests)

    def __call__(self, serviceName, version, **kwargs):
        self.calls.append((serviceName, version))
        if serviceName in self.apis:
            return self.apis[serviceName]
        if serviceName == 'run':
            services = SimpleNamespace(get=self._get_run_service)
            return SimpleNamespace(projects=lambda: SimpleNamespace(locations=lambda: SimpleNamespace(services=lambda: services)))
        if serviceName == 'cloudresourcemanager':
            return SimpleNamespace(projects=lambda: SimpleNamespace(getAncestry=self._get_ancestry, list=self._list_projects))
        raise AssertionError(f'unexpected discovery.build({serviceName!r}, {version!r})')

    def _get_run_service(self, name):
        self.run_services.append(name)
        return _execute({'status': {'url': self.worker_url}})

    def _get_ancestry(self, projectId, body):
        return _execute(self.ancestry_error or self.ancestry)

    def _list_projects(self, parent, pageSize=None, pageToken=None):
        """v3 ``projects.list``: no direct children. A folder scan on the bare fakes reconciles nothing, because
        ``FakeAssets.add`` reports no parent unless asked to; install a FakeResourceManager to test the comparison."""
        return _execute({})


class FakeResourceManager:
    """The Resource Manager calls behind ``get_effective_org_policies`` (``app.services.org_policies``):
    ``projects.getAncestry`` and ``listOrgPolicies`` on organizations, folders and projects (v1), and
    ``folders.get`` (v3); and behind a folder scan's membership check (``app.services.resource_manager``):
    ``projects.list`` (v3). Install it for both versions with
    ``gcp.discovery.apis['cloudresourcemanager'] = FakeResourceManager(...)``.

    ``policies`` maps a resource (``'organizations/1'``, ``'folders/2'``, ``'projects/p'``) to the boolean
    constraints set *on* it, ``{constraint_id: enforced}``; ``parents`` maps a folder resource to its parent
    resource; ``ancestry`` maps a project ID to its ancestors bottom-up, as the API lists them:
    ``[('project', 'p'), ('folder', '2'), ('organization', '1')]``; ``children`` maps a folder resource to
    its direct child projects as v3 returns them (``{'projectId': 'p', 'displayName': 'P', 'name':
    'projects/123'}``; ``state`` defaults to ACTIVE). ``listed`` records the resources whose policies were
    listed, in order; ``children_listed`` the ``(parent, pageSize, pageToken)`` of every ``projects.list``.
    ``children_error`` makes ``projects.list`` raise; ``page_size`` makes it page (``nextPageToken`` until
    the last page) instead of answering in one.
    """

    def __init__(self, policies, parents=None, ancestry=None, children=None):
        self.policies = policies
        self.parents = parents or {}
        self.ancestry = ancestry or {}
        self.children = children or {}
        self.children_error = None
        self.page_size = None
        self.listed = []
        self.children_listed = []

    def _list_org_policies(self, resource, body):
        self.listed.append(resource)
        return _execute({'policies': [{'constraint': f'constraints/{constraint}', 'booleanPolicy': {'enforced': enforced}}
                                      for constraint, enforced in self.policies.get(resource, {}).items()]})

    def _get_folder(self, name):
        return _execute({'name': name, 'parent': self.parents[name]})

    def _get_ancestry(self, projectId, body):
        return _execute({'ancestor': [{'resourceId': {'type': kind, 'id': resource_id}} for kind, resource_id in self.ancestry[projectId]]})

    def _list_projects(self, parent, pageSize=None, pageToken=None):
        self.children_listed.append((parent, pageSize, pageToken))
        if self.children_error:
            return _execute(self.children_error)
        children = [dict({'state': 'ACTIVE', 'parent': parent}, **child) for child in self.children.get(parent, [])]
        if not self.page_size:
            return _execute({'projects': children})
        start = int(pageToken or 0)
        page = {'projects': children[start:start + self.page_size]}
        if start + self.page_size < len(children):
            page['nextPageToken'] = str(start + self.page_size)
        return _execute(page)

    def organizations(self):
        return SimpleNamespace(listOrgPolicies=self._list_org_policies)

    def folders(self):
        return SimpleNamespace(listOrgPolicies=self._list_org_policies, get=self._get_folder)

    def projects(self):
        return SimpleNamespace(listOrgPolicies=self._list_org_policies, getAncestry=self._get_ancestry, list=self._list_projects)


class FakeGemini:
    """Stands in for Gemini; records every prompt as ``(model, prompt)``.

    ``client`` replaces ``app.services.gemini.get_client``: a google-genai client
    whose ``models.list()`` returns ``models`` and ``models.generate_content()``
    answers ``reply`` (a string, or a function of the prompt) or raises ``error``.
    """

    # What Vertex AI lists, in its order: old and preview models, Lite and specialized variants.
    MODELS = ['gemini-1.5-pro-002', 'gemini-2.5-flash', 'gemini-2.5-flash-lite', 'gemini-3-flash-preview',
              'gemini-3.5-flash', 'gemini-3.1-flash-image', 'gemini-3.5-flash-lite', 'gemini-3.8-flash',
              'gemini-3.7-flash', 'gemini-3.10-flash-preview', 'gemini-3.8-flash-cyber', 'gemini-live-2.5-flash-native-audio']
    NEWEST_STABLE_FLASH = 'gemini-3.8-flash'

    def __init__(self):
        self.reply = 'gcloud compute firewall-rules delete allow-all --project=test-project'
        self.error = None  # raised by generate_content()
        self.genai_error = None  # raised instead of ``error``, when set (a google-genai ClientError, e.g. a 429)
        self.clients = []  # google-genai clients requested: (project, location)
        self.prompts = []
        self.models = [f'publishers/google/models/{model}' for model in self.MODELS]
        self.list_error = None
        self.list_calls = 0
        self.unavailable = set()  # models that generate_content() answers with 404

    def _generate(self, model, prompt, error):
        self.prompts.append((model, prompt))
        if error:
            raise error
        reply = self.reply(prompt) if callable(self.reply) else self.reply
        return SimpleNamespace(text=reply)

    def client(self, project, location):
        self.clients.append((project, location))
        gemini = self

        class FakeModels:
            def list(self, config=None):
                gemini.list_calls += 1
                if gemini.list_error:
                    raise gemini.list_error
                return [SimpleNamespace(name=name) for name in gemini.models]

            def generate_content(self, *, model, contents, config=None):
                if model in gemini.unavailable:
                    gemini.prompts.append((model, contents))
                    raise genai_errors.ClientError(404, {'error': {'code': 404, 'status': 'NOT_FOUND', 'message': f'Publisher model {model} was not found'}})
                return gemini._generate(model, contents, gemini.genai_error or gemini.error)

        return SimpleNamespace(models=FakeModels())


class FakeAssets:
    """Replaces ``asset_v1.AssetServiceClient``: searches return the added resources of the requested types,
    listings (``list_assets``) the added assets under the requested parent."""

    def __init__(self):
        self.resources = []
        self.error = None
        self.requests = []
        self.assets = []
        self.list_errors = {}  # asset type -> error its listing raises
        self.list_requests = []
        # v17.1: IAM policy search results (objects with asset_type, resource, project, policy.bindings) and its error
        self.iam_policies = []
        self.iam_error = None
        self.iam_queries = []
        self.client_error = None  # raised when a client is built (v20.1: a check with no client writes an Error record)

    def add(self, kind, resource_id, display_name, parent=None, project_number=None, organization=None):
        """Adds a folder or a project (``kind`` is ``'folders'`` or ``'projects'``); ``parent`` is what Asset Search
        reports as the parent, e.g. ``'folders/42'`` (``None``: the fake reports none); ``project_number`` and
        ``organization`` fill the search result's ``project`` and ``organization`` fields (v17.1)."""
        self.resources.append(SimpleNamespace(
            name=f'//cloudresourcemanager.googleapis.com/{kind}/{resource_id}',
            display_name=display_name, asset_type=ASSET_TYPES[kind],
            parent_full_resource_name=f'//cloudresourcemanager.googleapis.com/{parent}' if parent else '',
            project=f'projects/{project_number}' if project_number else '', organization=f'organizations/{organization}' if organization else ''))

    def number_parents(self, parent):
        """``{'projects/<number>'}`` for a ``projects/<id>`` parent whose project was added with a number: a listing under the project ID
        returns the assets the inventory names by project number too, as the API does (v20.1: the per-project checks list this way)."""
        if not parent.startswith('projects/'):
            return set()
        name = f'//cloudresourcemanager.googleapis.com/{parent}'
        return {r.project for r in self.resources if r.name == name and getattr(r, 'project', '')}

    def add_service_account(self, email, project_id, project_number, folder=None):
        """Adds an ``iam.googleapis.com/ServiceAccount`` search result (v17.1)."""
        self.resources.append(SimpleNamespace(
            name=f'//iam.googleapis.com/projects/{project_id}/serviceAccounts/{email}', display_name=email.split('@')[0],
            asset_type='iam.googleapis.com/ServiceAccount', project=f'projects/{project_number}',
            folders=[f'folders/{folder}'] if folder else [], organization=f'organizations/{ORG_ID}',
            parent_full_resource_name=f'//cloudresourcemanager.googleapis.com/projects/{project_id}'))

    def add_asset(self, asset_type, name, data, folder=None, project_number=None):
        """Adds an asset for ``list_assets``: ``name`` is its full name (``//compute.googleapis.com/projects/p1/global/snapshots/s1``),
        ``data`` its resource data. It is listed under its project, under ``folder`` (a folder ID) if given, and under the organization.
        ``project_number`` fills ``resource.parent`` and ``ancestors`` (v17.1)."""
        project_id = name.split('/projects/', 1)[1].split('/', 1)[0]
        parents = {f'projects/{project_id}', f'organizations/{ORG_ID}'} | ({f'folders/{folder}'} if folder else set())
        resource = SimpleNamespace(data=data, parent=f'//cloudresourcemanager.googleapis.com/projects/{project_number}' if project_number else '')
        ancestors = ([f'projects/{project_number}'] if project_number else []) + ([f'folders/{folder}'] if folder else []) + [f'organizations/{ORG_ID}']
        self.assets.append(SimpleNamespace(asset_type=asset_type, name=name, resource=resource, parents=parents, ancestors=ancestors))

    def add_iam_policy(self, asset_type, resource, bindings, project_number=None, folders=()):
        """Adds an IAM policy search result (v17.1): ``bindings`` are ``(role, [members])`` pairs."""
        self.iam_policies.append(SimpleNamespace(
            asset_type=asset_type, resource=resource, project=f'projects/{project_number}' if project_number else '',
            organization=f'organizations/{ORG_ID}', folders=[f'folders/{f}' for f in folders],
            policy=SimpleNamespace(bindings=[SimpleNamespace(role=role, members=list(members)) for role, members in bindings])))

    @property
    def client_class(self):
        assets = self

        class FakeAssetServiceClient:
            def __init__(self, *args, **kwargs):
                if assets.client_error:
                    raise assets.client_error

            def search_all_resources(self, request):
                assets.requests.append(request)
                if assets.error:
                    raise assets.error
                types = request.get('asset_types')  # absent or empty: every type, as the API searches (v19.1's Platform Footprint)
                return [r for r in assets.resources if not types or r.asset_type in types]

            def list_assets(self, request):
                assets.list_requests.append(request)
                for asset_type in request['asset_types']:
                    if asset_type in assets.list_errors:
                        raise assets.list_errors[asset_type]
                content = request.get('content_type')
                wants_iam = str(content).endswith('IAM_POLICY') or content == 2  # v19.3: an IAM_POLICY listing returns the policy assets (those with ``iam_policy``), a RESOURCE one the rest
                parents = {request['parent']} | assets.number_parents(request['parent'])
                return [a for a in assets.assets if a.asset_type in request['asset_types'] and parents & a.parents and hasattr(a, 'iam_policy') == wants_iam]

            def search_all_iam_policies(self, request):
                assets.iam_queries.append(request['query'])
                if assets.iam_error:
                    raise assets.iam_error
                query = request['query']
                if query.startswith('policy:"') or query.startswith('policy:("'):  # the policies that mention one member, or (v20.3) any of a batch
                    emails = re.findall(r'"([^"]+)"', query)
                    return [p for p in assets.iam_policies if any(f'serviceAccount:{email}' in b.members for b in p.policy.bindings for email in emails)]
                return list(assets.iam_policies)

        return FakeAssetServiceClient


def insight(target_resource, description):
    """A Recommender insight about ``target_resource`` (``None``: an insight without target resources)."""
    return SimpleNamespace(target_resources=[target_resource] if target_resource else [], description=description)


class FakeRecommender:
    """Replaces ``recommender_v1.RecommenderClient``: insights (or errors) by insight-type id,
    recommendations by recommender id, and ``project_errors`` (project id -> error) for every call about a project."""

    def __init__(self):
        self.insights = {}
        self.recommendations = {}
        self.errors = {}
        self.project_errors = {}
        self.parents = []

    @property
    def client_class(self):
        recommender = self

        class FakeRecommenderClient:
            def __init__(self, *args, **kwargs):
                pass

            def _answer(self, parent, by_id):
                recommender.parents.append(parent)
                project_id, type_id = parent.split('/')[1], parent.rsplit('/', 1)[-1]
                error = recommender.project_errors.get(project_id) or recommender.errors.get(type_id)
                if error is not None:
                    raise error
                return list(by_id.get(type_id, []))

            def list_insights(self, parent=None, filter=None, request=None):
                return self._answer(parent or request['parent'], recommender.insights)

            def list_recommendations(self, parent=None, filter=None, request=None):
                return self._answer(parent or request['parent'], recommender.recommendations)

        return FakeRecommenderClient


class FakeGcp:
    """One fake per GCP entry point the app uses; :meth:`install` patches them in."""

    def __init__(self):
        self.storage = FakeStorageClient()
        self.tasks = FakeTasksClient()
        self.discovery = FakeDiscovery()
        self.assets = FakeAssets()
        self.recommender = FakeRecommender()
        self.gemini = FakeGemini()
        self.credentials = FakeCredentials()
        self.auth_scopes = []  # the scopes of every google.auth.default() call

    @property
    def bucket(self):
        """The results bucket, ``TEST_ENV['RESULTS_BUCKET']``."""
        return self.storage.bucket(TEST_ENV['RESULTS_BUCKET'])

    def auth_default(self, scopes=None, **kwargs):
        self.auth_scopes.append(scopes)
        return self.credentials, TEST_ENV['PROJECT_ID']

    def install(self, monkeypatch):
        """Patches the library attributes the app reads at call time.

        A name bound at import time is not covered: ``app.services.gemini.get_client``
        is re-pointed by the ``gcp`` fixture in conftest.py.
        """
        import google.auth
        from google.cloud import asset_v1, recommender_v1, storage, tasks_v2
        from googleapiclient import discovery

        monkeypatch.setattr(google.auth, 'default', self.auth_default)
        monkeypatch.setattr(discovery, 'build', self.discovery)
        monkeypatch.setattr(storage, 'Client', lambda *args, project=None, **kwargs: self.storage.for_project(project))
        monkeypatch.setattr(tasks_v2, 'CloudTasksClient', lambda *args, **kwargs: self.tasks)
        monkeypatch.setattr(asset_v1, 'AssetServiceClient', self.assets.client_class)
        monkeypatch.setattr(recommender_v1, 'RecommenderClient', self.recommender.client_class)
