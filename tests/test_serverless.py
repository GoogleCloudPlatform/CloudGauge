"""
v18.6 — Serverless and edge exposure, the serverless half: the rules of ``app.checks.serverless`` on fixtures of the shapes Asset
Inventory and the Cloud Run v2 API return (the production services as read in the survey, names changed), and the checks end to end.
"""
from types import SimpleNamespace

from app.checks import registry, serverless as sl
from app.checks.categories import CATEGORY_MAP
from app.checks.not_checked import NOT_CHECKED
from app.reporting.changes import RESHAPED_CHECKS

JOB = 'job-186'
AR, IR, C = 'Action Required', 'Investigation Recommended', 'Compliant'
PROJECT, NUMBER, REGION = 'stark-run-prod', '208800000000', 'asia-south1'
DEFAULT = f'{NUMBER}-compute@developer.gserviceaccount.com'
DEDICATED = f'web@{PROJECT}.iam.gserviceaccount.com'
COMPUTE = f'https://www.googleapis.com/compute/v1/projects/{PROJECT}'


class Sink:
    def __init__(self):
        self.records = []

    def write_finding(self, job_id, name, record):
        assert job_id == JOB
        self.records.append((name, record))

    def by_check(self):
        return {record['Check']: record for _, record in self.records if record['Check'] != NOT_CHECKED}

    def not_checked(self):
        return [row for _, record in self.records if record['Check'] == NOT_CHECKED for row in record['Finding']]


def resource_name(name, kind='services', project=PROJECT, region=REGION, service='run'):
    return f'//{service}.googleapis.com/projects/{project}/locations/{region}/{kind}/{name}'


def service(name, ingress='all', account=DEFAULT, iap=None, no_iam=None, labels=None, project=PROJECT, region=REGION):
    """A Cloud Run service as the inventory shows it (Knative v1: annotations on the metadata, the account in the template)."""
    annotations = {'run.googleapis.com/ingress': ingress, 'run.googleapis.com/ingress-status': ingress}
    if iap is not None:
        annotations['run.googleapis.com/iap-enabled'] = str(iap).lower()
    if no_iam is not None:
        annotations['run.googleapis.com/invoker-iam-disabled'] = str(no_iam).lower()
    data = {'apiVersion': 'serving.knative.dev/v1', 'kind': 'Service',
            'metadata': {'name': name, 'namespace': NUMBER, 'annotations': annotations, 'labels': {'cloud.googleapis.com/location': region, **(labels or {})}},
            'spec': {'template': {'spec': {'serviceAccountName': account, 'containers': [{'image': f'gcr.io/{project}/{name}'}]}}, 'traffic': [{'percent': 100, 'latestRevision': True}]},
            'status': {'url': f'https://{name}-m5pcizyabq-el.a.run.app'}}
    return SimpleNamespace(name=resource_name(name, project=project, region=region), resource=SimpleNamespace(data=data))


def v2_service(name, ingress='INGRESS_TRAFFIC_ALL', account=DEFAULT, iap=None, no_iam=None, labels=None, project=PROJECT, region=REGION):
    """The same service from the v2 API."""
    data = {'name': f'projects/{project}/locations/{region}/services/{name}', 'ingress': ingress, 'template': {'serviceAccount': account}, 'labels': labels or {},
            'uri': f'https://{name}-m5pcizyabq-el.a.run.app'}
    if iap is not None:
        data['iapEnabled'] = iap
    if no_iam is not None:
        data['invokerIamDisabled'] = no_iam
    return data


def run_job(name, account=DEFAULT, project=PROJECT, region=REGION):
    data = {'apiVersion': 'run.googleapis.com/v1', 'kind': 'Job', 'metadata': {'name': name, 'namespace': NUMBER},
            'spec': {'template': {'spec': {'template': {'spec': {'serviceAccountName': account, 'containers': [{'image': 'x'}]}}}}}}
    return SimpleNamespace(name=resource_name(name, 'jobs', project=project, region=region), resource=SimpleNamespace(data=data))


def function_gen1(name, ingress='ALLOW_ALL', account=f'{PROJECT}@appspot.gserviceaccount.com', http=True, project=PROJECT, region=REGION):
    data = {'name': f'projects/{project}/locations/{region}/functions/{name}', 'status': 'ACTIVE', 'ingressSettings': ingress, 'serviceAccountEmail': account, 'runtime': 'python312'}
    data['httpsTrigger' if http else 'eventTrigger'] = {'url': f'https://{region}-{project}.cloudfunctions.net/{name}'} if http else {'eventType': 'google.storage.object.finalize'}
    return SimpleNamespace(name=resource_name(name, 'functions', project=project, region=region, service='cloudfunctions'), resource=SimpleNamespace(data=data))


def function_gen2(name, service_name, project=PROJECT, region=REGION):
    data = {'name': f'projects/{project}/locations/{region}/functions/{name}', 'environment': 'GEN_2', 'state': 'ACTIVE',
            'serviceConfig': {'service': f'projects/{project}/locations/{region}/services/{service_name}', 'serviceAccountEmail': DEFAULT, 'ingressSettings': 'ALLOW_ALL',
                              'uri': f'https://{service_name}-m5pcizyabq-el.a.run.app'}}
    return SimpleNamespace(name=resource_name(name, 'functions', project=project, region=region, service='cloudfunctions'), resource=SimpleNamespace(data=data))


def neg(name, service_name=None, function_name=None, url_mask=None, project=PROJECT, region=REGION):
    data = {'name': name, 'networkEndpointType': 'SERVERLESS', 'selfLink': f'{COMPUTE}/regions/{region}/networkEndpointGroups/{name}', 'region': f'{COMPUTE}/regions/{region}'}
    if service_name:
        data['cloudRun'] = {'service': service_name}
    if url_mask:
        data['cloudRun'] = {'urlMask': url_mask}
    if function_name:
        data['cloudFunction'] = {'function': function_name}
    return SimpleNamespace(name=f'//compute.googleapis.com/projects/{project}/regions/{region}/networkEndpointGroups/{name}', resource=SimpleNamespace(data=data))


def backend_service(name, *neg_names, scheme='EXTERNAL_MANAGED', project=PROJECT, region=REGION):
    data = {'name': name, 'loadBalancingScheme': scheme, 'protocol': 'HTTPS', 'selfLink': f'{COMPUTE}/global/backendServices/{name}',
            'backends': [{'group': f'{COMPUTE}/regions/{region}/networkEndpointGroups/{n}'} for n in neg_names], 'securityPolicy': f'{COMPUTE}/global/securityPolicies/edge'}
    return SimpleNamespace(name=f'//compute.googleapis.com/projects/{project}/global/backendServices/{name}', resource=SimpleNamespace(data=data))


def policy_result(resource, role, members, asset_type='run.googleapis.com/Service'):
    return SimpleNamespace(asset_type=asset_type, resource=resource, policy=SimpleNamespace(bindings=[SimpleNamespace(role=role, members=list(members))]))


def grouped_of(*assets):
    return sl.by_kind(list(assets))


# --- facts -----------------------------------------------------------------------------------------------------------------

def test_service_facts_from_the_inventory_and_from_the_v2_api_agree():
    asset = service('web', ingress='all', iap=True, labels={'goog-managed-by': 'cloudfunctions'})
    fact = sl.service_facts(PROJECT, asset.resource.data, asset.name)
    assert fact == {'kind': sl.FUNCTION_2, 'project_id': PROJECT, 'name': 'web', 'location': REGION, 'resource': resource_name('web'), 'ingress': 'all', 'iap': True,
                    'invoker_iam_disabled': False, 'account': DEFAULT, 'project_number': NUMBER}
    fresh = sl.service_facts(PROJECT, v2_service('web', 'INGRESS_TRAFFIC_ALL', iap=True, labels={'goog-managed-by': 'cloudfunctions'}), f'projects/{PROJECT}/locations/{REGION}/services/web')
    assert {k: v for k, v in fresh.items() if k != 'project_number'} == {k: v for k, v in fact.items() if k != 'project_number'} and fresh['project_number'] == ''
    # The three ingress spellings, the two public settings, an unset account.
    assert sl.service_facts(PROJECT, v2_service('a', 'INGRESS_TRAFFIC_INTERNAL_ONLY', no_iam=True))['ingress'] == 'internal'
    assert sl.service_facts(PROJECT, v2_service('a', 'INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER'))['ingress'] == 'internal-and-cloud-load-balancing'
    assert sl.service_facts(PROJECT, service('b', ingress='internal-and-cloud-load-balancing', no_iam=True).resource.data, resource_name('b'))['invoker_iam_disabled'] is True
    assert sl.service_facts(PROJECT, service('c', account='').resource.data, resource_name('c'))['account'] == '' and sl.ingress_of(None) == 'all'
    job = sl.job_facts(PROJECT, run_job('nightly').resource.data, resource_name('nightly', 'jobs'))
    assert (job['kind'], job['name'], job['location'], job['account'], job['project_number']) == (sl.JOB, 'nightly', REGION, DEFAULT, NUMBER)
    assert sl.job_facts(PROJECT, {'name': f'projects/{PROJECT}/locations/{REGION}/jobs/j2', 'template': {'template': {'serviceAccount': DEDICATED}}})['account'] == DEDICATED
    gen1 = sl.function_facts(PROJECT, function_gen1('hook').resource.data, resource_name('hook', 'functions', service='cloudfunctions'))
    assert (gen1['kind'], gen1['ingress'], gen1['account'], gen1['http'], gen1['resource']) == (sl.FUNCTION_1, 'all', f'{PROJECT}@appspot.gserviceaccount.com', True,
                                                                                                  resource_name('hook', 'functions', service='cloudfunctions'))
    assert sl.function_facts(PROJECT, function_gen1('worker', http=False).resource.data, '')['http'] is False
    gen2 = sl.function_facts(PROJECT, function_gen2('api', 'api-svc').resource.data, '')
    assert (gen2['kind'], gen2['service'], gen2['account']) == (sl.FUNCTION_2, f'projects/{PROJECT}/locations/{REGION}/services/api-svc', DEFAULT)
    # From the v2 Functions API both generations come under serviceConfig; environment tells them apart.
    assert sl.function_facts(PROJECT, {'name': f'projects/{PROJECT}/locations/{REGION}/functions/f', 'environment': 'GEN_1', 'serviceConfig': {'ingressSettings': 'ALLOW_INTERNAL_ONLY', 'uri': 'https://x'}})['kind'] == sl.FUNCTION_1
    assert sl.function_facts(PROJECT, {'name': f'projects/{PROJECT}/locations/{REGION}/functions/f', 'environment': 'GEN_2', 'serviceConfig': {'uri': 'https://x'}})['kind'] == sl.FUNCTION_2


def test_workloads_from_the_inventory_label_gen2_services_and_join_load_balancers():
    grouped = grouped_of(service('web'), service('api-svc', account=DEFAULT), function_gen2('api', 'api-svc'), function_gen1('hook'), run_job('nightly'),
                         neg('neg-web', 'web'), neg('neg-hook', function_name='hook'), neg('neg-mask', url_mask='<service>.example.test'),
                         backend_service('bes-ext', 'neg-web', 'neg-mask'), backend_service('bes-fn', 'neg-hook'), backend_service('bes-int', 'neg-web', scheme='INTERNAL_MANAGED'))
    workloads = sl.workloads_from_inventory(grouped)
    assert {w['name']: w['kind'] for w in workloads.values()} == {'web': sl.SERVICE, 'api-svc': sl.FUNCTION_2, 'hook': sl.FUNCTION_1, 'nightly': sl.JOB}
    assert sl.behind_load_balancers(grouped) == {resource_name('web'): 'bes-ext', resource_name('hook', 'functions', service='cloudfunctions'): 'bes-fn'}
    assert sl.behind_load_balancers(grouped_of(neg('neg-web', 'web'), backend_service('bes-int', 'neg-web', scheme='INTERNAL_MANAGED'))) == {}
    invokers = sl.public_invokers(sl.public_policy_rows([policy_result(resource_name('web'), 'roles/run.invoker', ['allUsers']),
                                                          policy_result(resource_name('api-svc'), 'roles/run.viewer', ['allAuthenticatedUsers']),
                                                          policy_result(resource_name('hook', 'functions', service='cloudfunctions'), 'roles/cloudfunctions.invoker', ['user:a@example.test', 'allAuthenticatedUsers'])]))
    assert invokers == {resource_name('web'): 'allUsers', resource_name('hook', 'functions', service='cloudfunctions'): 'allAuthenticatedUsers'}


# --- Serverless Exposure ---------------------------------------------------------------------------------------------------

def test_exposure_rows_by_binding_setting_iap_ingress_and_load_balancer():
    grouped = grouped_of(service('open-binding'), service('open-setting', no_iam=True), service('iap-front', iap=True, no_iam=False), service('worker', ingress='internal', no_iam=True),
                         service('behind-lb'), service('behind-lb-locked', ingress='internal-and-cloud-load-balancing'), service('behind-lb-iap', iap=True),
                         service('private'), function_gen1('hook'), function_gen1('event', http=False), run_job('nightly'),
                         neg('neg-1', 'behind-lb'), neg('neg-2', 'behind-lb-locked'), neg('neg-3', 'behind-lb-iap'), backend_service('bes', 'neg-1', 'neg-2', 'neg-3'))
    workloads, fronted = sl.workloads_from_inventory(grouped), sl.behind_load_balancers(grouped)
    invokers = {resource_name('open-binding'): 'allUsers', resource_name('behind-lb-locked'): 'allUsers', resource_name('iap-front'): 'allUsers',
                resource_name('hook', 'functions', service='cloudfunctions'): 'allAuthenticatedUsers'}
    rows = sl.exposure_rows(workloads, fronted, invokers)
    assert [(r['Workload'], r['Kind'], r['Issue'], r['Invoker'], r['_status']) for r in rows] == [
        ('hook', sl.FUNCTION_1, 'Public endpoint.', 'public', IR), ('behind-lb', sl.SERVICE, 'Load balancer bypassed.', 'IAM', AR),
        ('behind-lb-iap', sl.SERVICE, 'Load balancer bypassed.', 'IAM', IR), ('open-binding', sl.SERVICE, 'Public endpoint.', 'public', IR),
        ('open-setting', sl.SERVICE, 'Public endpoint.', 'public', IR)]
    by_name = {r['Workload']: r for r in rows}
    assert by_name['behind-lb']['Detail'] == ('Behind backend service bes but ingress is all: the run.app URL answers directly, around the load balancer and any Cloud Armor policy on it '
                                             '(callers need the invoker role).')
    assert by_name['behind-lb']['Fix'] == f'gcloud run services update behind-lb --region={REGION} --project={PROJECT} --ingress=internal-and-cloud-load-balancing'
    assert 'IAP on the service still authenticates callers' in by_name['behind-lb-iap']['Detail']
    assert by_name['open-binding']['Detail'] == ('Anyone on the internet reaches the run.app URL (allUsers holds the invoker role; ingress all; IAP off). Legitimate for a public site — '
                                                'otherwise put IAP or an authenticated caller in front.')
    assert by_name['open-binding']['Fix'] == (f'gcloud run services remove-iam-policy-binding open-binding --region={REGION} --project={PROJECT} --member=allUsers --role=roles/run.invoker'
                                             f'  # or front it with IAP: gcloud run services update open-binding --region={REGION} --project={PROJECT} --iap')
    assert by_name['open-setting']['Detail'].startswith('Anyone on the internet reaches the run.app URL (the invoker IAM check is disabled;')
    assert by_name['open-setting']['Fix'] == (f'gcloud run services update open-setting --region={REGION} --project={PROJECT} --invoker-iam-check  # then grant roles/run.invoker to the callers, '
                                             f'or front it with IAP: gcloud run services update open-setting --region={REGION} --project={PROJECT} --iap')
    assert by_name['hook']['Detail'].startswith('Anyone on the internet reaches the cloudfunctions.net URL (allAuthenticatedUsers holds the invoker role;')
    assert by_name['hook']['Fix'] == f'gcloud functions remove-invoker-policy-binding hook --region={REGION} --project={PROJECT} --member=allAuthenticatedUsers  # then grant the invoker role to the callers'
    assert all(set(r) == {'Project', 'Workload', 'Location', 'Kind', 'Ingress', 'Invoker', 'Issue', 'Detail', 'Fix', '_status'} for r in rows)
    # A gen-1 function behind a load balancer with ingress all: the same bypass, the functions fix.
    grouped = grouped_of(function_gen1('hook'), neg('neg-f', function_name='hook'), backend_service('bes', 'neg-f'))
    rows = sl.exposure_rows(sl.workloads_from_inventory(grouped), sl.behind_load_balancers(grouped), {})
    assert [(r['Issue'], r['_status'], r['Fix']) for r in rows] == [('Load balancer bypassed.', AR, f'gcloud functions deploy hook --region={REGION} --project={PROJECT} --ingress-settings=internal-and-gclb')]


# --- Serverless Service Accounts -------------------------------------------------------------------------------------------

def test_service_account_rows_by_account_roles_and_kind():
    grouped = grouped_of(service('quiz'), service('web', account=DEDICATED), service('unset', account=''), service('legacy', account=f'{PROJECT}@appspot.gserviceaccount.com'),
                         service('api-svc'), function_gen2('api', 'api-svc'), function_gen1('hook'), run_job('nightly'))
    workloads = sl.workloads_from_inventory(grouped)
    assert sl.default_accounts_in_use(workloads) == [f'{PROJECT}@appspot.gserviceaccount.com', DEFAULT]
    rows = sl.service_account_rows(workloads, {DEFAULT: {'roles/run.admin', 'roles/compute.admin', 'roles/logging.logWriter'}, f'{PROJECT}@appspot.gserviceaccount.com': set()})
    assert [(r['Workload'], r['Kind'], r['Service Account'], r['_status']) for r in rows] == [
        ('hook', sl.FUNCTION_1, f'{PROJECT}@appspot.gserviceaccount.com', IR), ('api-svc', sl.FUNCTION_2, DEFAULT, AR), ('nightly', sl.JOB, DEFAULT, AR),
        ('legacy', sl.SERVICE, f'{PROJECT}@appspot.gserviceaccount.com', IR), ('quiz', sl.SERVICE, DEFAULT, AR), ('unset', sl.SERVICE, DEFAULT, AR)]
    by_name = {r['Workload']: r for r in rows}
    assert by_name['quiz']['Detail'] == ('Runs as the Compute Engine default service account, which holds roles/compute.admin on the project — every role is reachable from the '
                                        'container (a Cloud Run token has no scope limit).')
    assert by_name['quiz']['Fix'] == (f'gcloud iam service-accounts create run-quiz --project={PROJECT} && gcloud run services update quiz --region={REGION} --project={PROJECT} '
                                     f'--service-account=run-quiz@{PROJECT}.iam.gserviceaccount.com  # grant it the roles the workload needs first')
    assert by_name['hook']['Detail'].startswith('Runs as the App Engine default service account (no privileged role today)')
    assert by_name['hook']['Fix'].startswith(f'gcloud iam service-accounts create fn-hook --project={PROJECT} && gcloud functions deploy hook --region={REGION}')
    assert by_name['nightly']['Fix'].split(' && ')[1].startswith(f'gcloud run jobs update nightly --region={REGION} --project={PROJECT} --service-account=job-nightly@')
    assert all(set(r) == {'Project', 'Workload', 'Location', 'Kind', 'Service Account', 'Issue', 'Detail', 'Fix', '_status'} for r in rows)
    # Roles not read: Investigation and said so; an unset account whose project number is unknown is named as such.
    rows = sl.service_account_rows(sl.workloads_from_inventory(grouped_of(service('quiz'))), {DEFAULT: None})
    assert rows[0]['_status'] == IR and 'its roles could not be read' in rows[0]['Detail']
    unknown = {'r': {**sl.service_facts(PROJECT, v2_service('x', account=''), f'projects/{PROJECT}/locations/{REGION}/services/x')}}
    assert [(r['Service Account'], r['_status']) for r in sl.service_account_rows(unknown, {})] == [('(not set: the Compute Engine default)', IR)]
    assert sl.service_account_rows(sl.workloads_from_inventory(grouped_of(service('web', account=DEDICATED))), {}) == []


# --- the checks end to end ------------------------------------------------------------------------------------------------------

class Inventory:
    def __init__(self, assets=(), public=(), bindings=None, error=None, search_error=None, resources=None, resource_error=None):
        self.assets, self.public, self.bindings, self.error, self.search_error = list(assets), list(public), bindings or {}, error, search_error
        self.resources, self.resource_error, self.requests, self.queries, self.searches, self.scopes = resources or {}, resource_error, [], [], [], []

    def list_assets(self, request):
        self.requests.append(request)
        if self.error:
            raise self.error
        parent = str(request.get('parent') or '')
        if parent.startswith('projects/'):  # v20.1: one listing per project (the index names some assets by project number: those stay)
            project_id = parent.split('/', 1)[1]
            owned = [a for a in self.assets if f'/projects/{project_id}/' in a.name or a.name.split('/projects/')[-1].split('/')[0].isdigit()]
        else:
            owned = self.assets
        return [a for a in owned if any(a.name.startswith('//' + t.split('/')[0]) for t in request['asset_types'])]

    def search_all_iam_policies(self, request):
        self.queries.append(request['query'])
        self.scopes.append(request['scope'])
        if self.search_error:
            raise self.search_error
        if request['query'].startswith('memberTypes:'):
            return iter([r for r in self.public if not request['scope'].startswith('projects/') or f"/projects/{request['scope'].split('/', 1)[1]}/" in r.resource])
        email = request['query'].split('"')[1]
        bindings = [SimpleNamespace(role=role, members=[f'serviceAccount:{email}']) for role in self.bindings.get(email, [])]
        return iter([SimpleNamespace(asset_type='cloudresourcemanager.googleapis.com/Project', resource=f'//cloudresourcemanager.googleapis.com/projects/{PROJECT}',
                                     policy=SimpleNamespace(bindings=bindings))] if bindings else [])

    def search_all_resources(self, request):
        self.searches.append(request)
        if self.resource_error:
            raise self.resource_error
        return iter(self.resources.get(tuple(request['asset_types']), []))


class _Call:
    def __init__(self, api, path, **kwargs):
        self.api, self.path, self.kwargs = api, path, kwargs

    def execute(self):
        return self.api.answer(self.path, self.kwargs)


class RunApi:
    """``projects().locations().services().list/list_next/getIamPolicy`` and ``jobs().list`` of the Cloud Run v2 API; ``functions().list`` of Cloud Functions v2."""
    def __init__(self, services=(), jobs=(), functions=(), policies=None, error=None, policy_error=None):
        self.data = {'services': list(services), 'jobs': list(jobs), 'functions': list(functions)}
        self.policies, self.error, self.policy_error, self.calls = policies or {}, error, policy_error, []

    def projects(self):
        return self

    def locations(self):
        return self

    def services(self):
        return _Collection(self, 'services')

    def jobs(self):
        return _Collection(self, 'jobs')

    def functions(self):
        return _Collection(self, 'functions')

    def answer(self, path, kwargs):
        self.calls.append((path, kwargs))
        if path == 'getIamPolicy':
            if self.policy_error:
                raise self.policy_error
            return {'bindings': [{'role': 'roles/run.invoker', 'members': members}] for members in [self.policies.get(kwargs['resource'])] if members} or {'etag': 'x'}
        if self.error:
            raise self.error
        if path == 'jobs':
            return {'jobs': [j for j in self.data['jobs'] if j['name'].startswith(kwargs['parent'] + '/')]}
        return {path: self.data[path]}


class _Collection:
    def __init__(self, api, path):
        self.api, self.path = api, path

    def list(self, parent):
        return _Call(self.api, self.path, parent=parent)

    def list_next(self, previous_request, previous_response):
        return None

    def getIamPolicy(self, resource):
        return _Call(self.api, 'getIamPolicy', resource=resource)


INVENTORY = [service('quiz', no_iam=True), service('web', ingress='all', iap=True, account=DEDICATED), service('worker', ingress='internal', account=DEDICATED),
             service('demo', account=DEDICATED), run_job('nightly', account=DEDICATED), function_gen1('hook', account=DEDICATED, ingress='ALLOW_INTERNAL_ONLY')]
PUBLIC = [policy_result(resource_name('demo'), 'roles/run.invoker', ['allUsers'])]


PROJECTS = [{'projectId': PROJECT, 'projectNumber': NUMBER}]


def test_check_serverless_posture_end_to_end(gcp, monkeypatch):
    inventory = Inventory(INVENTORY, PUBLIC, {DEFAULT: ['roles/editor']})
    apis = {'run': RunApi(services=[v2_service('quiz', no_iam=True), v2_service('web', iap=True, account=DEDICATED), v2_service('worker', 'INGRESS_TRAFFIC_INTERNAL_ONLY', account=DEDICATED),
                                    v2_service('demo', account=DEDICATED)],
                          jobs=[{'name': f'projects/{PROJECT}/locations/{REGION}/jobs/nightly', 'template': {'template': {'serviceAccount': DEDICATED}}}],
                          policies={f'projects/{PROJECT}/locations/{REGION}/services/demo': ['allUsers']}),
            'cloudfunctions': RunApi(functions=[{'name': f'projects/{PROJECT}/locations/{REGION}/functions/hook', 'environment': 'GEN_1',
                                                 'serviceConfig': {'ingressSettings': 'ALLOW_INTERNAL_ONLY', 'serviceAccountEmail': DEDICATED, 'uri': 'https://x'}}])}
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    monkeypatch.setattr(sl.gcp, 'api_build', lambda name, version, **kwargs: apis[name])
    sink = Sink()
    sl.check_serverless_posture('organization', '987654321', JOB, PROJECTS, sink=sink)
    records = sink.by_check()
    assert {name: record['Status'] for name, record in records.items()} == {'Serverless Exposure': IR, 'Serverless Service Accounts': AR}
    assert [(r['Workload'], r['Issue'], r['Invoker']) for r in records['Serverless Exposure']['Finding']] == [('demo', 'Public endpoint.', 'public'), ('quiz', 'Public endpoint.', 'public')]
    assert [(r['Workload'], r['Service Account']) for r in records['Serverless Service Accounts']['Finding']] == [('quiz', DEFAULT)]
    assert records['Serverless Service Accounts']['Finding'][0]['Detail'].startswith('Runs as the Compute Engine default service account, which holds roles/editor')
    # v20.1: the inventory and the public-invoker search are read per project; the roles of a default account under the whole scope, as before.
    assert [(r['parent'], r['asset_types']) for r in inventory.requests] == [(f'projects/{PROJECT}', sl.SERVERLESS_TYPES)]
    assert list(zip(inventory.queries, inventory.scopes)) == [(sl.PUBLIC_QUERY, f'projects/{PROJECT}'), (f'policy:"{DEFAULT}"', 'organizations/987654321')] and sink.not_checked() == []
    assert [c[0] for c in apis['run'].calls] == ['services', 'jobs', 'getIamPolicy', 'getIamPolicy', 'getIamPolicy', 'getIamPolicy'] and [c[0] for c in apis['cloudfunctions'].calls] == ['functions']
    assert all('_status' not in r for record in records.values() for r in record['Finding'])
    # The API is the copy of record: quiz turned its invoker check back on and moved to a dedicated account, demo lost its public binding, a new public service appeared.
    apis['run'] = RunApi(services=[v2_service('quiz', account=DEDICATED), v2_service('web', iap=True, account=DEDICATED), v2_service('demo', account=DEDICATED), v2_service('new', no_iam=True)],
                         jobs=[{'name': f'projects/{PROJECT}/locations/{REGION}/jobs/nightly', 'template': {'template': {'serviceAccount': DEDICATED}}}])
    sink = Sink()
    sl.check_serverless_posture('organization', '987654321', JOB, PROJECTS, sink=sink)
    records = sink.by_check()
    assert [(r['Workload'], r['Issue']) for r in records['Serverless Exposure']['Finding']] == [('new', 'Public endpoint.')]
    assert [(r['Workload'], r['Service Account']) for r in records['Serverless Service Accounts']['Finding']] == [('new', DEFAULT)]
    # The API reads failing: the inventory's copy serves, and Projects not checked says so.
    apis = {'run': RunApi(error=RuntimeError('403 run.services.list denied')), 'cloudfunctions': RunApi(error=RuntimeError('403 Cloud Functions API has not been used in project'))}
    sink = Sink()
    sl.check_serverless_posture('organization', '987654321', JOB, PROJECTS, sink=sink)
    assert [(r['Workload'], r['Issue']) for r in sink.by_check()['Serverless Exposure']['Finding']] == [('demo', 'Public endpoint.'), ('quiz', 'Public endpoint.')]
    assert [(r['Project'], r['Skipped check']) for r in sink.not_checked()] == [
        (PROJECT, "Serverless Exposure (Cloud Run services and jobs: the API read failed; the inventory's copy was used, which can lag changes by hours)"),
        (PROJECT, "Serverless Exposure (Cloud Functions: the API read failed; the inventory's copy was used, which can lag changes by hours)")]
    # A policy read failing keeps the search's copy; the public search failing is noted; the roles search failing is noted under the other record.
    apis = {'run': RunApi(services=[v2_service('demo', account=DEDICATED), v2_service('quiz', no_iam=True)], policy_error=RuntimeError('429 quota')), 'cloudfunctions': RunApi()}
    inventory = Inventory([service('demo', account=DEDICATED), service('quiz', no_iam=True)], PUBLIC, search_error=RuntimeError('503 search'))
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    sink = Sink()
    sl.check_serverless_posture('project', PROJECT, JOB, PROJECTS, sink=sink)
    assert [(r['Workload'], r['Invoker']) for r in sink.by_check()['Serverless Exposure']['Finding']] == [('quiz', 'public')]  # demo's binding is unknown without the search
    assert 'could not be read' in sink.by_check()['Serverless Service Accounts']['Finding'][0]['Detail']
    assert [(r['Project'], r['Skipped check']) for r in sink.not_checked()] == [
        (PROJECT, 'Serverless Exposure (public invokers: the IAM policy search failed; only the invoker-check setting and the API policies were read)'),
        (PROJECT, "Serverless Exposure (invoker policy of demo: the API read failed; the IAM search's copy was used)"),
        (PROJECT, "Serverless Exposure (invoker policy of quiz: the API read failed; the IAM search's copy was used)"),
        (f'projects/{PROJECT}', f'Serverless Service Accounts (roles of {DEFAULT}: the IAM search failed)')]
    # Nothing in the projects: two all-clear rows and no API call. A project whose listing fails: noted under both records, the rest judged.
    api = RunApi()
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: Inventory())
    monkeypatch.setattr(sl.gcp, 'api_build', lambda name, version, **kwargs: api)
    sink = Sink()
    sl.check_serverless_posture('folder', '42', JOB, PROJECTS, sink=sink)
    assert {name: record['Finding'] for name, record in sink.by_check().items()} == {'Serverless Exposure': [{'Status': sl.EXPOSURE_ALL_CLEAR}],
                                                                                      'Serverless Service Accounts': [{'Status': sl.SERVERLESS_SA_ALL_CLEAR}]}
    assert api.calls == []
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: Inventory(error=RuntimeError('503 inventory unavailable')))
    sink = Sink()
    sl.check_serverless_posture('folder', '42', JOB, PROJECTS, sink=sink)
    assert {name: record['Status'] for name, record in sink.by_check().items()} == {'Serverless Exposure': C, 'Serverless Service Accounts': C}
    assert [(r['Project'], r['Skipped check']) for r in sink.not_checked()] == [(PROJECT, "Serverless Exposure (the inventory listing failed; the project's workloads were not judged)"),
                                                                             (PROJECT, "Serverless Service Accounts (the inventory listing failed; the project's workloads were not judged)")]
    # No Asset Inventory client at all: two Errors.
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: (_ for _ in ()).throw(RuntimeError('no credentials')))
    sink = Sink()
    sl.check_serverless_posture('folder', '42', JOB, PROJECTS, sink=sink)
    assert {name: record['Status'] for name, record in sink.by_check().items()} == {'Serverless Exposure': 'Error', 'Serverless Service Accounts': 'Error'}


def test_check_serverless_posture_reads_each_project_of_a_shard(gcp, monkeypatch):
    """v20.1: a project-level check — the shard's projects are listed and searched one by one, and the rows of both come out as one scan's would."""
    other, other_number = 'stark-run-dev', '208800000001'
    inventory = Inventory([service('quiz', no_iam=True), service('api', account=DEDICATED, project=other), run_job('nightly', project=other, account=f'{other_number}-compute@developer.gserviceaccount.com')],
                          [policy_result(resource_name('api', project=other), 'roles/run.invoker', ['allAuthenticatedUsers'])], {DEFAULT: ['roles/editor']})
    run_apis = {PROJECT: RunApi(services=[v2_service('quiz', no_iam=True)]),
                other: RunApi(services=[v2_service('api', account=DEDICATED, project=other)],
                              jobs=[{'name': f'projects/{other}/locations/{REGION}/jobs/nightly', 'template': {'template': {'serviceAccount': f'{other_number}-compute@developer.gserviceaccount.com'}}}],
                              policies={f'projects/{other}/locations/{REGION}/services/api': ['allAuthenticatedUsers']})}

    class RunByProject:  # one v2 client answering for both projects: the parent names the project
        def projects(self):
            return self

        def locations(self):
            return self

        def services(self):
            return _Routed(run_apis, 'services')

        def jobs(self):
            return _Routed(run_apis, 'jobs')
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    monkeypatch.setattr(sl.gcp, 'api_build', lambda name, version, **kwargs: RunByProject())
    sink = Sink()
    sl.check_serverless_posture('organization', '987654321', JOB, [*PROJECTS, {'projectId': other, 'projectNumber': other_number}], sink=sink)
    records = sink.by_check()
    assert [r['parent'] for r in inventory.requests] == [f'projects/{PROJECT}', f'projects/{other}']
    assert inventory.scopes == [f'projects/{other}', f'projects/{PROJECT}', 'organizations/987654321', 'organizations/987654321']  # two public searches (project order), two accounts' roles
    assert [(r['Project'], r['Workload'], r['Invoker']) for r in records['Serverless Exposure']['Finding']] == [(other, 'api', 'public'), (PROJECT, 'quiz', 'public')]
    assert [(r['Project'], r['Workload']) for r in records['Serverless Service Accounts']['Finding']] == [(other, 'nightly'), (PROJECT, 'quiz')]
    assert sink.not_checked() == []


class _Routed:
    """``services()`` / ``jobs()`` of :class:`RunByProject`: a :class:`_Collection` of the project's ``RunApi``, chosen by the parent or resource."""
    def __init__(self, apis, collection):
        self.apis, self.collection = apis, collection

    def _collection(self, name):
        return _Collection(self.apis[name.split('projects/', 1)[1].split('/', 1)[0]], self.collection)

    def list(self, parent):
        return self._collection(parent).list(parent=parent)

    def list_next(self, previous_request, previous_response):
        return None

    def getIamPolicy(self, resource):
        return self._collection(resource).getIamPolicy(resource=resource)


class ComputeEdge:
    """``networkEndpointGroups().aggregatedList`` and ``backendServices().aggregatedList`` per project: the API's copy of the load balancers."""
    def __init__(self, negs=(), backends=(), error=None):
        self.negs, self.backends, self.error, self.listed, self._collection = list(negs), list(backends), error, [], None

    def networkEndpointGroups(self):
        self._collection = 'networkEndpointGroups'
        return self

    def backendServices(self):
        self._collection = 'backendServices'
        return self

    def aggregatedList(self, project):
        self.listed.append((self._collection, project))
        return self

    def aggregatedList_next(self, previous_request, previous_response):
        return None

    def execute(self):
        if self.error:
            raise self.error
        items = self.negs if self._collection == 'networkEndpointGroups' else self.backends
        return {'items': {f'regions/{REGION}': {self._collection: [dict(a.resource.data) for a in items]}}}


def test_refresh_load_balancers_reads_the_api_copy_and_falls_back(gcp, monkeypatch):
    """The first v18.6 canary: the index showed the backend service as created — ``backends: []`` — minutes after its NEG was added; the API has it."""
    stale = grouped_of(service('behind-lb'), neg('neg-1', 'behind-lb'), SimpleNamespace(name=f'//compute.googleapis.com/projects/{PROJECT}/global/backendServices/bes',
                                                                                        resource=SimpleNamespace(data={'name': 'bes', 'loadBalancingScheme': 'EXTERNAL_MANAGED', 'selfLink': f'{COMPUTE}/global/backendServices/bes', 'backends': []})))
    assert sl.behind_load_balancers(stale) == {}
    fresh_backend = backend_service('bes', 'neg-1')
    compute = ComputeEdge([neg('neg-1', 'behind-lb')], [fresh_backend])
    skipped = sl.NotChecked(sl.EXPOSURE_CHECK)
    refreshed = sl.refresh_load_balancers(dict(stale), compute, skipped)
    assert sl.behind_load_balancers(refreshed) == {resource_name('behind-lb'): 'bes'} and compute.listed == [('backendServices', PROJECT)]  # the NEGs stay the inventory's
    # A refused read keeps the inventory's copy and says so; a project without a serverless NEG is never asked.
    skipped = sl.NotChecked(sl.EXPOSURE_CHECK)
    refreshed = sl.refresh_load_balancers(dict(stale), ComputeEdge(error=RuntimeError('403 compute.backendServices.list denied')), skipped)
    assert sl.behind_load_balancers(refreshed) == {} and [(r['Project'], r['Skipped check']) for r in skipped.rows] == [
        (PROJECT, "Serverless Exposure (load balancers: the Compute API read failed; the inventory's copy was used, which can lag changes by hours)")]
    compute = ComputeEdge()
    sl.refresh_load_balancers(grouped_of(service('web')), compute, sl.NotChecked(sl.EXPOSURE_CHECK))
    assert compute.listed == []
    # End to end: the check asks the Compute API when the inventory shows a serverless NEG, and the bypass row follows the API's copy.
    inventory = Inventory([service('behind-lb', account=DEDICATED), neg('neg-1', 'behind-lb'), stale['backendServices'][0] and SimpleNamespace(
        name=f'//compute.googleapis.com/projects/{PROJECT}/global/backendServices/bes', resource=SimpleNamespace(data={'name': 'bes', 'loadBalancingScheme': 'EXTERNAL_MANAGED', 'selfLink': f'{COMPUTE}/global/backendServices/bes', 'backends': []}))])
    apis = {'run': RunApi(services=[v2_service('behind-lb', account=DEDICATED)]), 'compute': ComputeEdge([neg('neg-1', 'behind-lb')], [fresh_backend])}
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    monkeypatch.setattr(sl.gcp, 'api_build', lambda name, version, **kwargs: apis[name])
    sink = Sink()
    sl.check_serverless_posture('project', PROJECT, JOB, PROJECTS, sink=sink)
    assert [(r['Workload'], r['Issue']) for r in sink.by_check()['Serverless Exposure']['Finding']] == [('behind-lb', 'Load balancer bypassed.')] and sink.not_checked() == []


# --- Container Scanning Enabled ---------------------------------------------------------------------------------------------

def repository(project, number, location, name, fmt='DOCKER', mode='STANDARD_REPOSITORY', searched=True):
    full = f'//artifactregistry.googleapis.com/projects/{project}/locations/{location}/repositories/{name}'
    data = {'name': f'projects/{project}/locations/{location}/repositories/{name}', 'format': fmt, 'mode': mode}
    if searched:
        return SimpleNamespace(name=full, asset_type=sl.REPOSITORY, project=f'projects/{number}', versioned_resources=[{'version': 'v1', 'resource': data}])
    return SimpleNamespace(name=full, resource=SimpleNamespace(data=data, parent=f'//cloudresourcemanager.googleapis.com/projects/{number}'))


def scanning_service(number, state='ENABLED'):
    return SimpleNamespace(name=f'//serviceusage.googleapis.com/projects/{number}/services/{sl.SCANNING_API}', asset_type=sl.SERVICE_USAGE, project=f'projects/{number}', state=state)


def test_scanning_rows_per_project_with_standard_docker_repositories():
    repos = [sl.repository_facts(r) for r in (repository('p-a', '1', 'us', 'gcr.io'), repository('p-a', '1', 'asia-south1', 'images'), repository('p-a', '1', 'us', 'pypi', fmt='PYTHON'),
                                               repository('p-b', '2', 'us', 'mirror', mode='REMOTE_REPOSITORY'), repository('p-c', '3', 'europe-west1', 'apps'), repository('p-d', '4', 'us', 'svc', searched=False))]
    assert repos[0] == ('p-a', '1', 'gcr.io', 'DOCKER', 'STANDARD_REPOSITORY') and repos[5] == ('p-d', '4', 'svc', 'DOCKER', 'STANDARD_REPOSITORY')
    rows = sl.scanning_rows(repos, {'3'})
    assert [(r['Project'], r['Repositories'], r['_status']) for r in rows] == [('p-a', '2 Docker: gcr.io, images', IR), ('p-d', '1 Docker: svc', IR)]
    assert rows[0]['Fix'] == f'gcloud services enable {sl.SCANNING_API} --project=p-a' and rows[0]['Issue'] == 'Container scanning off.'
    assert sl.scanning_rows(repos, {'1', '3', '4'}) == [] and sl.scanning_rows([], set()) == []


class ServiceUsage:
    """``services().get(name=projects/P/services/S)``: the state per project (``None``: the API refuses)."""
    def __init__(self, states=None, error=None):
        self.states, self.error, self.asked = states or {}, error, []

    def services(self):
        return self

    def get(self, name):
        self.asked.append(name)
        return self

    def execute(self):
        if self.error:
            raise self.error
        project_id = self.asked[-1].split('/')[1]
        number = {PROJECT: NUMBER, 'stark-sandbox': '3'}.get(project_id, project_id)
        return {'name': f'projects/{number}/services/{sl.SCANNING_API}', 'state': self.states.get(project_id, 'DISABLED')}


def test_check_container_scanning_end_to_end(gcp, monkeypatch):
    repos = [repository(PROJECT, NUMBER, 'us', 'gcr.io'), repository('stark-sandbox', '3', 'us', 'gcr.io')]
    inventory = Inventory(resources={(sl.REPOSITORY,): repos, (sl.SERVICE_USAGE,): [scanning_service('3'), scanning_service('4', state='DISABLED')]})
    usage = ServiceUsage({'stark-sandbox': 'ENABLED'})  # the API agrees with the index
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    monkeypatch.setattr(sl.gcp, 'api_build', lambda *args, **kwargs: usage)
    sink = Sink()
    sl.check_container_scanning('organization', '987654321', JOB, sink=sink)
    record = sink.by_check()['Container Scanning Enabled']
    assert record['Status'] == IR and [r['Project'] for r in record['Finding']] == [PROJECT] and sink.not_checked() == []
    assert inventory.searches[1]['query'] == f'name:{sl.SCANNING_API}' and inventory.searches[0]['asset_types'] == [sl.REPOSITORY]
    assert usage.asked == [f'projects/{PROJECT}/services/{sl.SCANNING_API}', f'projects/stark-sandbox/services/{sl.SCANNING_API}']
    # The API is the copy of record: enabled since the index's snapshot (the closed loop), or disabled since.
    monkeypatch.setattr(sl.gcp, 'api_build', lambda *args, **kwargs: ServiceUsage({PROJECT: 'ENABLED', 'stark-sandbox': 'DISABLED'}))
    sink = Sink()
    sl.check_container_scanning('organization', '987654321', JOB, sink=sink)
    assert [r['Project'] for r in sink.by_check()['Container Scanning Enabled']['Finding']] == ['stark-sandbox']
    # The API refused: the index's answer stands, and Projects not checked says so.
    monkeypatch.setattr(sl.gcp, 'api_build', lambda *args, **kwargs: ServiceUsage(error=RuntimeError('403 serviceusage.services.get denied')))
    sink = Sink()
    sl.check_container_scanning('organization', '987654321', JOB, sink=sink)
    assert [r['Project'] for r in sink.by_check()['Container Scanning Enabled']['Finding']] == [PROJECT]
    assert [(r['Project'], r['Skipped check']) for r in sink.not_checked()] == [(p, "Container Scanning Enabled (Artifact Analysis: the Service Usage read failed; the inventory's answer was used, which can lag an enablement by minutes)") for p in (PROJECT, 'stark-sandbox')]
    # The repository search failing: the listing serves (project numbers from the assets' parents). No repositories: all clear, nothing else read.
    inventory = Inventory([repository(PROJECT, NUMBER, 'us', 'gcr.io', searched=False)], resource_error=RuntimeError('400 read mask'))
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    sink = Sink()
    sl.check_container_scanning('project', PROJECT, JOB, sink=sink)
    assert sink.by_check()['Container Scanning Enabled']['Status'] == 'Error'  # the service search fails too under this fake
    inventory, usage = Inventory(resources={(sl.REPOSITORY,): []}), ServiceUsage()
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    monkeypatch.setattr(sl.gcp, 'api_build', lambda *args, **kwargs: usage)
    sink = Sink()
    sl.check_container_scanning('folder', '42', JOB, sink=sink)
    assert sink.by_check()['Container Scanning Enabled']['Finding'] == [{'Status': sl.SCANNING_ALL_CLEAR}] and len(inventory.searches) == 1 and usage.asked == []


def test_the_three_names_are_catalogued_scope_level_and_new():
    for name in (*sl.SERVERLESS_CHECKS, sl.SCANNING_CHECK):
        assert CATEGORY_MAP[name] == 'Security & Identity' and name not in RESHAPED_CHECKS
    assert sl.EXPOSURE_CHECK not in registry.SCOPE_LEVEL_CHECKS and sl.SCANNING_CHECK in registry.SCOPE_LEVEL_CHECKS  # v20.1: Serverless Exposure runs per project
    names = [spec.name for spec in registry.build_check_plan('folder', '42', JOB, [], [], [])]
    assert sl.EXPOSURE_CHECK in names and sl.SCANNING_CHECK in names and sl.SERVERLESS_SA_CHECK not in names  # the second record shares the first's spec
    assert sl.EXPOSURE_CHECK in [spec.name for spec in registry.project_check_plan('organization', '1', JOB, [{'projectId': PROJECT}], [], [])]
    assert sl.EXPOSURE_CHECK not in [spec.name for spec in registry.scope_check_plan('organization', '1', JOB)]


# --- v18.8: Serverless Cost Hygiene ------------------------------------------------------------------------------------------

CONNECTOR_NAME = f'projects/{PROJECT}/locations/{REGION}/connectors/conn-main'


def connector_asset(name='conn-main', project=PROJECT, region=REGION, network='vpc-main', subnet='', min_instances=2, max_instances=3, machine_type='e2-micro'):
    data = {'name': f'projects/{project}/locations/{region}/connectors/{name}', 'network': network, 'ipCidrRange': '10.8.0.0/28', 'state': 'READY',
            'minInstances': min_instances, 'maxInstances': max_instances, 'machineType': machine_type}
    if subnet:
        data['subnet'] = {'name': subnet, 'projectId': project}
    return SimpleNamespace(name=f'//vpcaccess.googleapis.com/projects/{project}/locations/{region}/connectors/{name}', resource=SimpleNamespace(data=data))


CONNECTOR_KEY, SQL_KEY, INTERFACES_KEY = 'run.googleapis.com/vpc-access-connector', 'run.googleapis.com/cloudsql-instances', 'run.googleapis.com/network-interfaces'


def with_template_annotations(asset, annotations):
    asset.resource.data['spec']['template']['metadata'] = {'annotations': dict(annotations)}
    return asset


def test_cost_facts_from_every_shape():
    # The inventory's Knative copy: the connector and the Cloud SQL instances live on the revision template's annotations.
    asset = with_template_annotations(service('api'), {CONNECTOR_KEY: 'conn-main', SQL_KEY: f'{PROJECT}:us-central1:db-0, {PROJECT}:{REGION}:db-1'})
    fact = sl.cost_facts(PROJECT, asset.resource.data, asset.name)
    assert fact == {'kind': sl.SERVICE, 'project_id': PROJECT, 'name': 'api', 'location': REGION, 'connector': CONNECTOR_NAME, 'direct_vpc': False,
                    'sql_instances': [f'{PROJECT}:us-central1:db-0', f'{PROJECT}:{REGION}:db-1']}
    direct = with_template_annotations(service('edge'), {INTERFACES_KEY: '[{"network":"vpc-main","subnetwork":"run-subnet"}]'})
    assert sl.cost_facts(PROJECT, direct.resource.data, direct.name)['direct_vpc'] is True and sl.cost_facts(PROJECT, direct.resource.data, direct.name)['connector'] == ''
    # The v2 API: template.vpcAccess and the Cloud SQL volumes; a job's template is one level down.
    data = {**v2_service('api'), 'template': {'serviceAccount': DEFAULT, 'vpcAccess': {'connector': CONNECTOR_NAME, 'egress': 'ALL_TRAFFIC'},
                                              'volumes': [{'name': 'cloudsql', 'cloudSqlInstance': {'instances': [f'{PROJECT}:us-central1:db-0']}}]}}
    fact = sl.cost_facts(PROJECT, data, data['name'])
    assert (fact['name'], fact['connector'], fact['sql_instances']) == ('api', CONNECTOR_NAME, [f'{PROJECT}:us-central1:db-0'])
    job = {'name': f'projects/{PROJECT}/locations/{REGION}/jobs/nightly', 'template': {'template': {'serviceAccount': DEFAULT, 'vpcAccess': {'networkInterfaces': [{'network': 'vpc-main'}]}}}}
    assert sl.cost_facts(PROJECT, job, job['name'], sl.JOB) == {'kind': sl.JOB, 'project_id': PROJECT, 'name': 'nightly', 'location': REGION, 'connector': '', 'direct_vpc': True, 'sql_instances': []}
    # A gen-2 function from the inventory names its service and its connector.
    function = function_gen2('hook2', 'hook2')
    function.resource.data['serviceConfig']['vpcConnector'] = CONNECTOR_NAME
    fact = sl.cost_facts(PROJECT, function.resource.data, function.name, sl.FUNCTION_2)
    assert (fact['kind'], fact['name'], fact['connector']) == (sl.FUNCTION_2, 'hook2', CONNECTOR_NAME)
    assert sl.connector_key(PROJECT, REGION, 'conn-main') == CONNECTOR_NAME and sl.connector_key(PROJECT, REGION, f'//vpcaccess.googleapis.com/{CONNECTOR_NAME}') == CONNECTOR_NAME
    assert sl.sql_region(f'{PROJECT}:us-central1:db-0') == 'us-central1' and sl.sql_region('db-0') == ''


def test_cost_workloads_merge_gen2_functions_into_their_services():
    function = function_gen2('hook2', 'hook2')
    function.resource.data['serviceConfig']['vpcConnector'] = CONNECTOR_NAME
    grouped = grouped_of(service('hook2', labels={'goog-managed-by': 'cloudfunctions'}), service('web'), run_job('nightly'), function, connector_asset())
    workloads = sl.cost_workloads(grouped)
    assert sorted(workloads) == [(PROJECT, REGION, 'hook2'), (PROJECT, REGION, 'job:nightly'), (PROJECT, REGION, 'web')]
    assert workloads[(PROJECT, REGION, 'hook2')]['kind'] == sl.FUNCTION_2 and workloads[(PROJECT, REGION, 'hook2')]['connector'] == CONNECTOR_NAME
    connector = sl.connector_facts(grouped['connectors'][0])
    assert connector == {'key': CONNECTOR_NAME, 'project_id': PROJECT, 'name': 'conn-main', 'region': REGION, 'network': 'vpc-main', 'subnet': '', 'min_instances': 2, 'max_instances': 3,
                         'machine_type': 'e2-micro'}


def test_serverless_cost_rows_connector_idle_connector_and_cross_region_sql():
    api = with_template_annotations(service('api', account=DEDICATED), {CONNECTOR_KEY: 'conn-main', SQL_KEY: f'{PROJECT}:us-central1:db-0'})
    local = with_template_annotations(service('local'), {SQL_KEY: f'{PROJECT}:{REGION}:db-1'})  # same region: fine
    direct = with_template_annotations(service('direct'), {INTERFACES_KEY: '[{"network":"vpc-main"}]'})  # Direct VPC: fine
    job = run_job('nightly')
    job.resource.data['spec']['template']['spec']['template']['metadata'] = {'annotations': {'run.googleapis.com/vpc-access-connector': 'other-conn'}}  # a connector the inventory lacks
    workloads = sl.cost_workloads(grouped_of(api, local, direct, job))
    connectors = [sl.connector_facts(sl.by_kind([connector_asset(subnet='run-subnet')])['connectors'][0]), sl.connector_facts(sl.by_kind([connector_asset('idle-conn', region='us-central1', min_instances=3, max_instances=10, machine_type='e2-standard-4')])['connectors'][0])]
    rows = sl.serverless_cost_rows(workloads, connectors)
    assert [(r['Workload'], r['Kind'], r['Issue'], r['_status']) for r in rows] == [
        ('nightly', sl.JOB, 'Serverless VPC Access connector.', IR), ('api', sl.SERVICE, 'Serverless VPC Access connector.', IR), ('api', sl.SERVICE, 'Cloud SQL in another region.', IR),
        ('idle-conn', 'connector', 'Idle connector.', IR)]
    assert rows[1]['Detail'] == ('Egress goes through connector conn-main in asia-south1 keeps 2–3 e2-micro instances billed around the clock; Direct VPC egress sends it from the subnet '
                                 'itself and scales to zero with the workload.')
    assert rows[1]['Fix'] == f'gcloud run services update api --region={REGION} --project={PROJECT} --network=vpc-main --subnet=run-subnet --clear-vpc-connector  # the subnet needs free addresses for the instances'
    assert rows[0]['Fix'].startswith(f'gcloud run jobs update nightly --region={REGION} --project={PROJECT} --network=<network> --subnet=<subnet with free addresses> --clear-vpc-connector')
    assert rows[0]['Detail'].startswith('Egress goes through connector other-conn (its instances are billed around the clock)')
    assert rows[2]['Detail'] == f'Connects to {PROJECT}:us-central1:db-0 in us-central1 from {REGION}: every query crosses regions (egress billed, latency on each round trip).'
    assert rows[2]['Fix'] == f'gcloud run deploy api --region=us-central1 --project={PROJECT} --image=<the image>  # redeploy beside the instance, or add a read replica in {REGION}'
    assert rows[3]['Detail'] == 'No service, job or function routes through it, and its 3–10 e2-standard-4 instances bill around the clock.'
    assert rows[3]['Fix'] == f'gcloud compute networks vpc-access connectors delete idle-conn --region=us-central1 --project={PROJECT}'
    assert sl.serverless_cost_rows({}, []) == []


class VpcAccessApi:
    def __init__(self, connectors=(), error=None):
        self.connectors_, self.error, self.parents = list(connectors), error, []

    def projects(self):
        return self

    def locations(self):
        return self

    def connectors(self):
        return self

    def list(self, parent):
        self.parents.append(parent)
        return _Call(self, 'connectors', parent=parent)

    def list_next(self, previous_request, previous_response):
        return None

    def answer(self, path, kwargs):
        if self.error:
            raise self.error
        return {'connectors': [c for c in self.connectors_ if c['name'].startswith(kwargs['parent'] + '/')]}


def test_check_serverless_cost_end_to_end(gcp, monkeypatch):
    api = with_template_annotations(service('api', account=DEDICATED), {CONNECTOR_KEY: 'conn-main'})
    inventory = Inventory([api, service('web'), run_job('nightly'), connector_asset(), connector_asset('old-conn')])
    fresh_api = {**v2_service('api', account=DEDICATED), 'template': {'serviceAccount': DEDICATED, 'vpcAccess': {'connector': CONNECTOR_NAME}}}
    apis = {'run': RunApi(services=[fresh_api, v2_service('web')], jobs=[{'name': f'projects/{PROJECT}/locations/{REGION}/jobs/nightly', 'template': {'template': {'serviceAccount': DEDICATED}}}]),
            'vpcaccess': VpcAccessApi(connectors=[connector_asset().resource.data, connector_asset('old-conn').resource.data])}
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    monkeypatch.setattr(sl.gcp, 'api_build', lambda name, version, **kwargs: apis[name])
    sink = Sink()
    sl.check_serverless_cost('organization', '987654321', JOB, PROJECTS, sink=sink)
    record = sink.by_check()[sl.COST_CHECK]
    assert record['Status'] == IR and [(r['Workload'], r['Issue']) for r in record['Finding']] == [('api', 'Serverless VPC Access connector.'), ('old-conn', 'Idle connector.')]
    assert [(r['parent'], r['asset_types']) for r in inventory.requests] == [(f'projects/{PROJECT}', sl.COST_TYPES)] and sink.not_checked() == []  # v20.1: per project
    assert [c[0] for c in apis['run'].calls] == ['services', 'jobs'] and apis['vpcaccess'].parents == [f'projects/{PROJECT}/locations/{REGION}']
    # The APIs are the copy of record: api moved to Direct VPC egress and old-conn was deleted — the inventory still shows both.
    apis['run'] = RunApi(services=[{**v2_service('api', account=DEDICATED), 'template': {'serviceAccount': DEDICATED, 'vpcAccess': {'networkInterfaces': [{'network': 'vpc-main', 'subnetwork': 'run-subnet'}]}}}, v2_service('web')],
                         jobs=[{'name': f'projects/{PROJECT}/locations/{REGION}/jobs/nightly', 'template': {'template': {'serviceAccount': DEDICATED}}}])
    apis['vpcaccess'] = VpcAccessApi(connectors=[connector_asset().resource.data])
    sink = Sink()
    sl.check_serverless_cost('organization', '987654321', JOB, PROJECTS, sink=sink)
    record = sink.by_check()[sl.COST_CHECK]
    assert [(r['Workload'], r['Issue']) for r in record['Finding']] == [('conn-main', 'Idle connector.')]  # nothing routes through it any more
    # Refused reads: the inventory's copy stands, said under Projects not checked.
    apis['run'] = RunApi(error=RuntimeError('run down'))
    apis['vpcaccess'] = VpcAccessApi(error=RuntimeError('vpcaccess down'))
    sink = Sink()
    sl.check_serverless_cost('folder', '42', JOB, PROJECTS, sink=sink)
    assert [(r['Workload'], r['Issue']) for r in sink.by_check()[sl.COST_CHECK]['Finding']] == [('api', 'Serverless VPC Access connector.'), ('old-conn', 'Idle connector.')]
    assert [(r['Project'], r['Reason']) for r in sink.not_checked()] == [(PROJECT, 'run down'), (PROJECT, 'vpcaccess down')]
    assert sink.not_checked()[0]['Skipped check'].startswith(f'{sl.COST_CHECK} (Cloud Run services and jobs: the API read failed')
    # Nothing serverless at all: the all-clear row, no API call.
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: Inventory([]))
    sink = Sink()
    sl.check_serverless_cost('project', PROJECT, JOB, PROJECTS, sink=sink)
    assert sink.by_check()[sl.COST_CHECK] == {'Check': sl.COST_CHECK, 'Status': C, 'Finding': [{'Status': sl.COST_ALL_CLEAR}]}
    # A project whose listing fails: its line under Projects not checked (v20.1). No client at all: an Error record.
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: Inventory(error=RuntimeError('inventory down')))
    sink = Sink()
    sl.check_serverless_cost('project', PROJECT, JOB, PROJECTS, sink=sink)
    assert sink.by_check()[sl.COST_CHECK]['Status'] == C
    assert [(r['Project'], r['Skipped check'], r['Reason']) for r in sink.not_checked()] == [(PROJECT, f"{sl.COST_CHECK} (the inventory listing failed; the project's workloads were not judged)", 'inventory down')]
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: (_ for _ in ()).throw(RuntimeError('no credentials')))
    sink = Sink()
    sl.check_serverless_cost('project', PROJECT, JOB, PROJECTS, sink=sink)
    assert sink.by_check()[sl.COST_CHECK] == {'Check': sl.COST_CHECK, 'Status': 'Error', 'Finding': [{'Error': 'no credentials'}]}


def test_serverless_cost_is_catalogued_per_project_and_new():
    assert CATEGORY_MAP[sl.COST_CHECK] == 'Cost Optimization' and sl.COST_CHECK not in RESHAPED_CHECKS and sl.COST_CHECK not in registry.SCOPE_LEVEL_CHECKS  # v20.1: per project
    assert sl.COST_CHECK in [spec.name for spec in registry.build_check_plan('project', PROJECT, JOB, [], [], [])]
    assert sl.COST_CHECK in [spec.name for spec in registry.project_check_plan('organization', '1', JOB, [{'projectId': PROJECT}], [], [])]


def test_check_serverless_cost_names_projects_by_id_when_the_inventory_names_them_by_number(gcp, monkeypatch):
    """The first canary read the connector as ``projects/385964405060/…`` (the index names connectors by project number, as it does API keys and
    secrets): the row named the number, and a workload's short reference could not meet the connector's key."""
    api = with_template_annotations(service('api', account=DEDICATED), {CONNECTOR_KEY: 'conn-main'})
    numbered = connector_asset(project=NUMBER)
    inventory = Inventory([api, numbered, connector_asset('old-conn', project=NUMBER)])
    apis = {'run': RunApi(error=RuntimeError('run down')), 'vpcaccess': VpcAccessApi(error=RuntimeError('vpcaccess down'))}  # the inventory's copy stands
    monkeypatch.setattr(sl.gcp, 'asset_client', lambda credentials=None: inventory)
    monkeypatch.setattr(sl.gcp, 'api_build', lambda name, version, **kwargs: apis[name])
    sink = Sink()
    sl.check_serverless_cost('project', PROJECT, JOB, PROJECTS, sink=sink)
    rows = sink.by_check()[sl.COST_CHECK]['Finding']
    assert [(r['Project'], r['Workload'], r['Issue']) for r in rows] == [(PROJECT, 'api', 'Serverless VPC Access connector.'), (PROJECT, 'old-conn', 'Idle connector.')]
    assert rows[1]['Fix'] == f'gcloud compute networks vpc-access connectors delete old-conn --region={REGION} --project={PROJECT}'
    assert [r['project_id'] for r in (sl.connector_facts(sl.by_kind([numbered])['connectors'][0]),)] == [NUMBER]  # before the renaming
    assert all(s['asset_types'] != ['cloudresourcemanager.googleapis.com/Project'] for s in inventory.searches)  # v20.1: the project's own number renames; no project search
    # A project without a known number: the numbers stay.
    sink = Sink()
    sl.check_serverless_cost('project', PROJECT, JOB, [{'projectId': PROJECT}], sink=sink)
    assert [(r['Project'], r['Workload']) for r in sink.by_check()[sl.COST_CHECK]['Finding']] == [(PROJECT, 'api'), (NUMBER, 'conn-main'), (NUMBER, 'old-conn')]
