"""
v18.2 — GKE upgrade readiness & hygiene: the rules of ``app.checks.gke_operations`` on fixtures of the real shapes (the
production cluster as read in the plan, an Autopilot cluster, the probe cluster), the PodDisruptionBudget assets as
Asset Inventory shows them, the status ladder with Informational, and the two checks end to end.
"""
import base64
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.checks import gke_operations as ops
from app.checks.gke_security import hardening_issues
from app.checks.not_checked import NOT_CHECKED
from app.reporting.changes import RESHAPED_CHECKS, RULE_CHANGED

JOB = 'job-182'
NOW = datetime(2026, 11, 7, 12, 0, tzinfo=timezone.utc)
AR, IR, INFO, C = 'Action Required', 'Investigation Recommended', 'Informational', 'Compliant'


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


def stamp(days):
    return (NOW + timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')


def production_cluster(**overrides):
    """``cluster-stark`` as the plan read it: Extended channel, no window, notifications off, surge 1/0, nodes at the control plane's version."""
    data = {'name': 'cluster-stark', 'location': 'asia-south1', 'status': 'RUNNING', 'autopilot': {}, 'currentMasterVersion': '1.32.13-gke.2662000',
            'currentNodeVersion': '1.32.13-gke.2662000', 'releaseChannel': {'channel': 'EXTENDED'}, 'maintenancePolicy': {'resourceVersion': 'e3b0c442'},
            'notificationConfig': {'pubsub': {}}, 'ipAllocationPolicy': {'useIpAliases': True},
            'addonsConfig': {'dnsCacheConfig': {'enabled': True}, 'gcePersistentDiskCsiDriverConfig': {'enabled': True}},
            'monitoringConfig': {'componentConfig': {'enableComponents': ['SYSTEM_COMPONENTS', 'STATEFULSET', 'JOBSET', 'STORAGE', 'HPA', 'POD', 'DAEMONSET',
                                                                          'DEPLOYMENT', 'CADVISOR', 'KUBELET', 'DCGM']},
                                 'managedPrometheusConfig': {'enabled': True}},
            'nodePools': [{'name': 'default-pool', 'version': '1.32.13-gke.2662000', 'initialNodeCount': 1, 'management': {'autoRepair': True, 'autoUpgrade': True},
                           'upgradeSettings': {'maxSurge': 1, 'strategy': 'SURGE'},
                           'config': {'shieldedInstanceConfig': {'enableIntegrityMonitoring': True, 'enableSecureBoot': True}}}]}
    data.update(overrides)
    return data


def ready_cluster(**overrides):
    """A cluster with nothing to say: a window, full notifications, control-plane metrics, everything on."""
    ready = {'maintenancePolicy': {'window': {'recurringWindow': {'window': {'startTime': '2026-01-03T18:00:00Z', 'endTime': '2026-01-03T22:00:00Z'}, 'recurrence': 'FREQ=WEEKLY;BYDAY=SA,SU'}}},
             'notificationConfig': {'pubsub': {'enabled': True, 'topic': 'projects/p/topics/gke'}},
             'monitoringConfig': {'componentConfig': {'enableComponents': ['SYSTEM_COMPONENTS', 'APISERVER', 'SCHEDULER', 'CONTROLLER_MANAGER']}, 'managedPrometheusConfig': {'enabled': True}}}
    return production_cluster(**{**ready, **overrides})


def fact(data, project_id='p1'):
    return {'project_id': project_id, 'project_number': '111', 'name': data['name'], 'location': data['location'], 'data': data}


def pdb_asset(namespace, name, spec, status=None, project='p1', cluster='cluster-stark', location='asia-south1'):
    data = {'apiVersion': 'policy/v1', 'kind': 'PodDisruptionBudget', 'metadata': {'name': name, 'namespace': namespace}, 'spec': spec}
    if status is not None:
        data['status'] = status
    return SimpleNamespace(name=f'//container.googleapis.com/projects/{project}/locations/{location}/clusters/{cluster}/k8s/namespaces/{namespace}/policy/poddisruptionbudgets/{name}',
                           resource=SimpleNamespace(data=data))


def workload_asset(namespace, name, replicas, labels, kind='Deployment', project='p1', cluster='cluster-stark', location='asia-south1'):
    """A Deployment or StatefulSet as the inventory indexes it (2026-12-30): spec.replicas (a Struct float), the selector, the pod template's labels."""
    plural = 'deployments' if kind == 'Deployment' else 'statefulsets'
    data = {'apiVersion': 'apps/v1', 'kind': kind, 'metadata': {'name': name, 'namespace': namespace},
            'spec': {'replicas': float(replicas), 'selector': {'matchLabels': dict(labels)}, 'template': {'metadata': {'labels': dict(labels)}}},
            'status': {'replicas': float(replicas), 'readyReplicas': float(replicas), 'availableReplicas': float(replicas)}}
    return SimpleNamespace(name=f'//container.googleapis.com/projects/{project}/locations/{location}/clusters/{cluster}/k8s/namespaces/{namespace}/apps/{plural}/{name}',
                           resource=SimpleNamespace(data=data))


# --- the cluster facts ---------------------------------------------------------------------------------------------

def test_parse_time_reads_gke_timestamps():
    assert ops.parse_time('2026-11-21T00:00:00Z') == datetime(2026, 11, 21, tzinfo=timezone.utc)
    assert ops.parse_time('2026-11-21T00:00:00.123456Z') == datetime(2026, 11, 21, 0, 0, 0, 123456, tzinfo=timezone.utc)
    assert ops.parse_time('2026-11-21T05:30:00+05:30') == datetime(2026, 11, 21, tzinfo=timezone.utc)
    assert ops.parse_time('') is None and ops.parse_time('soon') is None


def test_maintenance_window_and_active_exclusions():
    assert ops.maintenance_window(production_cluster()) is None  # resourceVersion alone is no window
    assert ops.maintenance_window(ready_cluster()) is not None
    assert ops.maintenance_window(production_cluster(maintenancePolicy={'window': {'dailyMaintenanceWindow': {'startTime': '03:00', 'duration': 'PT4H0M0S'}}})) is not None
    exclusions = {'freeze': {'startTime': stamp(-1), 'endTime': stamp(13), 'maintenanceExclusionOptions': {'scope': 'NO_MINOR_OR_NODE_UPGRADES'}},
                  'over': {'startTime': stamp(-30), 'endTime': stamp(-2), 'maintenanceExclusionOptions': {'scope': 'NO_UPGRADES'}},
                  'patches-only': {'startTime': stamp(-1), 'endTime': stamp(20)},  # no options: the default scope, NO_UPGRADES
                  'broken': {'startTime': stamp(-1)}}
    cluster = production_cluster(maintenancePolicy={'window': {'maintenanceExclusions': exclusions}})
    assert [(name, scope, end.date().isoformat()) for name, scope, end in ops.active_exclusions(cluster, NOW)] == [
        ('freeze', 'NO_MINOR_OR_NODE_UPGRADES', '2026-11-20'), ('patches-only', 'NO_UPGRADES', '2026-11-27')]


def test_notification_gap():
    assert ops.notification_gap(production_cluster()) == 'off'  # pubsub: {}
    assert ops.notification_gap(production_cluster(notificationConfig={})) == 'off'
    assert ops.notification_gap(ready_cluster()) is None  # enabled, no filter: everything
    filtered = ready_cluster(notificationConfig={'pubsub': {'enabled': True, 'topic': 't', 'filter': {'eventType': ['UPGRADE_AVAILABLE_EVENT']}}})
    assert ops.notification_gap(filtered) == ['UPGRADE_EVENT', 'SECURITY_BULLETIN_EVENT']
    full = ready_cluster(notificationConfig={'pubsub': {'enabled': True, 'topic': 't', 'filter': {'eventType': ['UPGRADE_EVENT', 'SECURITY_BULLETIN_EVENT']}}})
    assert ops.notification_gap(full) is None


def test_surge_and_version_skew():
    assert ops.surge_issue({'upgradeSettings': {'maxSurge': 1, 'strategy': 'SURGE'}}) is None
    assert ops.surge_issue({'upgradeSettings': {'maxSurge': 0, 'maxUnavailable': 2}}) == (0, 2)  # strategy absent = SURGE
    assert ops.surge_issue({'upgradeSettings': {'strategy': 'BLUE_GREEN', 'maxUnavailable': 1}}) is None
    assert ops.surge_issue({}) is None
    assert ops.version_minor('1.32.13-gke.2662000') == (1, 32) and ops.version_minor('v1') is None and ops.version_minor('') is None
    assert ops.minors_behind('1.30.5-gke.1014001', '1.32.13-gke.2662000') == 2
    assert ops.minors_behind('1.32.1-gke.1', '1.32.13-gke.2662000') == 0
    assert ops.minors_behind('1.33.0-gke.1', '1.32.13-gke.2662000') == 0  # ahead: never
    assert ops.minors_behind(None, '1.32.13-gke.2662000') == 0


def test_upgrade_readiness_rows_of_the_production_cluster_and_of_a_ready_one():
    rows = ops.upgrade_readiness_rows(fact(production_cluster()), NOW)
    assert [(r['Node Pool'], r['Issue'], r['_status']) for r in rows] == [
        ('(cluster)', 'No maintenance window.', IR), ('(cluster)', 'Upgrade notifications off.', IR)]
    assert rows[0]['Fix'].startswith('gcloud container clusters update cluster-stark --location=asia-south1 --project=p1 --maintenance-window-start=')
    assert '--notification-config=pubsub=ENABLED,pubsub-topic=projects/p1/topics/gke-notifications' in rows[1]['Fix']
    assert ops.upgrade_readiness_rows(fact(ready_cluster()), NOW) == []


def test_upgrade_readiness_rows_pools_exclusions_and_autopilot():
    pools = [{'name': 'a', 'version': '1.30.5-gke.1', 'management': {'autoUpgrade': False}, 'upgradeSettings': {'maxSurge': 0, 'maxUnavailable': 1}},
             {'name': 'b', 'version': '1.30.5-gke.1', 'management': {'autoUpgrade': True}, 'upgradeSettings': {'strategy': 'BLUE_GREEN'}},
             {'name': 'c', 'version': '1.32.13-gke.2662000', 'management': {'autoUpgrade': True}}]
    exclusion = {'window': {'recurringWindow': {'window': {'startTime': '2026-01-03T18:00:00Z', 'endTime': '2026-01-03T22:00:00Z'}, 'recurrence': 'FREQ=WEEKLY;BYDAY=SA'},
                            'maintenanceExclusions': {'freeze': {'startTime': stamp(-1), 'endTime': stamp(13), 'maintenanceExclusionOptions': {'scope': 'NO_MINOR_OR_NODE_UPGRADES'}}}}}
    cluster = ready_cluster(nodePools=pools, maintenancePolicy=exclusion)
    rows = ops.upgrade_readiness_rows(fact(cluster), NOW)
    assert [(r['Node Pool'], r['Issue'], r['_status']) for r in rows] == [
        ('(cluster)', 'Maintenance exclusion freeze in force.', INFO),
        ('a', 'Capacity drops during upgrades.', IR), ('a', 'Node pool 2 minors behind the control plane.', IR),
        ('b', 'Node pool 2 minors behind the control plane.', INFO)]
    assert rows[0]['Detail'] == 'no minor or node upgrades until 2026-11-20: upgrades resume then.' and rows[0]['Fix'] == ''
    assert rows[1]['Fix'] == 'gcloud container node-pools update a --cluster=cluster-stark --location=asia-south1 --project=p1 --max-surge-upgrade=1 --max-unavailable-upgrade=0'
    assert rows[2]['Detail'].endswith('auto-upgrade is off, so the control plane cannot take its next minor until the pool moves.')
    assert rows[2]['Fix'] == 'gcloud container clusters upgrade cluster-stark --node-pool=a --cluster-version=1.32.13-gke.2662000 --location=asia-south1 --project=p1'
    assert rows[3]['Detail'].endswith('GKE will upgrade it in the next window (expect node recreation).')
    # Autopilot: the cluster rows, never the pool rows.
    auto = ops.upgrade_readiness_rows(fact(production_cluster(autopilot={'enabled': True}, nodePools=pools)), NOW)
    assert [r['Issue'] for r in auto] == ['No maintenance window.', 'Upgrade notifications off.']


# --- PodDisruptionBudgets ------------------------------------------------------------------------------------------

def test_pdb_facts_from_the_asset_name_and_a_zonal_cluster():
    facts = ops.pdb_facts(pdb_asset('payments', 'api-pdb', {'maxUnavailable': 0}, {'disruptionsAllowed': 0, 'expectedPods': 2}))
    assert (facts['project_id'], facts['location'], facts['cluster'], facts['namespace'], facts['name']) == ('p1', 'asia-south1', 'cluster-stark', 'payments', 'api-pdb')
    zonal = pdb_asset('web', 'x', {}, location='us-central1-a')
    zonal.name = zonal.name.replace('/locations/', '/zones/')
    assert ops.pdb_facts(zonal)['location'] == 'us-central1-a'
    assert ops.pdb_facts(SimpleNamespace(name='', resource=None)) == {'project_id': '', 'location': '', 'cluster': '', 'namespace': '', 'name': '', 'spec': {}, 'status': {}}


def test_pdb_assessment_spec_forms_and_status():
    unsatisfiable = 'No pod of this workload may ever be evicted: node drains stall (GKE waits up to an hour per node), scale-down never happens.'
    assert ops.pdb_assessment({'maxUnavailable': 0}, {}) == (AR, unsatisfiable)
    assert ops.pdb_assessment({'maxUnavailable': '0%'}, {'disruptionsAllowed': 0, 'expectedPods': 3}) == (AR, unsatisfiable)
    assert ops.pdb_assessment({'minAvailable': '100%'}, {}) == (AR, unsatisfiable)
    assert ops.pdb_assessment({'minAvailable': 3}, {'disruptionsAllowed': 0, 'currentHealthy': 3, 'expectedPods': 3}) == (
        AR, 'The budget keeps 3 of 3 pods: none may be evicted until the workload runs more replicas.')
    assert ops.pdb_assessment({'minAvailable': 2}, {'disruptionsAllowed': 0, 'currentHealthy': 2, 'expectedPods': 3}) == (
        IR, 'Allows no disruption right now: 2 of 3 pods healthy, a drain would block today.')
    assert ops.pdb_assessment({'minAvailable': 2}, {}) == (None, '')  # no status: an absolute minimum cannot be judged
    assert ops.pdb_assessment({'maxUnavailable': 1}, {'disruptionsAllowed': 1, 'expectedPods': 2}) == (None, '')
    assert ops.pdb_assessment({'maxUnavailable': '25%'}, {'disruptionsAllowed': 0, 'expectedPods': 0}) == (None, '')  # nothing scheduled: nothing to drain


def test_pdb_numbers_arrive_as_struct_floats_from_asset_inventory():
    """The inventory delivers Kubernetes numbers as protobuf Struct floats (``0.0``, ``2.0``): the first canary read none of the budgets."""
    status = {'disruptionsAllowed': 0.0, 'currentHealthy': 1.0, 'desiredHealthy': 1.0, 'expectedPods': 1.0, 'observedGeneration': 1.0}
    assert ops.pdb_assessment({'maxUnavailable': 0.0}, status)[0] == AR
    assert ops.pdb_assessment({'minAvailable': 2.0}, {'disruptionsAllowed': 0.0, 'currentHealthy': 2.0, 'expectedPods': 3.0}) == (
        IR, 'Allows no disruption right now: 2 of 3 pods healthy, a drain would block today.')
    assert ops.pdb_assessment({'minAvailable': 3.0}, {'disruptionsAllowed': 0.0, 'currentHealthy': 3.0, 'expectedPods': 3.0})[1] == \
        'The budget keeps 3 of 3 pods: none may be evicted until the workload runs more replicas.'
    assert ops.pdb_assessment({'maxUnavailable': 1.0}, {'disruptionsAllowed': 1.0, 'expectedPods': 2.0}) == (None, '')
    rows = ops.pdb_rows([pdb_asset('payments', 'api-pdb', {'maxUnavailable': 0.0}, status)])
    assert rows[0]['Detail'].startswith('maxUnavailable: 0 · disruptions allowed 0 · 1 of 1 pods healthy: ')
    assert ops.pdb_budget({'maxUnavailable': '25%'}) == 'maxUnavailable: 25%' and ops.pdb_budget({'minAvailable': 2.0}) == 'minAvailable: 2'


def test_pdb_rows_skip_the_system_namespaces_and_carry_the_fix():
    assets = [pdb_asset('kube-system', 'kube-dns-pdb', {'maxUnavailable': 0}, {'disruptionsAllowed': 0, 'expectedPods': 2}),
              pdb_asset('gmp-system', 'collector', {'maxUnavailable': 0}),
              pdb_asset('payments', 'api-pdb', {'maxUnavailable': 0}, {'disruptionsAllowed': 0, 'currentHealthy': 2, 'expectedPods': 2}),
              pdb_asset('web', 'frontend-pdb', {'minAvailable': 2}, {'disruptionsAllowed': 0, 'currentHealthy': 2, 'expectedPods': 3}),
              pdb_asset('web', 'worker-pdb', {'maxUnavailable': '25%'}, {'disruptionsAllowed': 1, 'expectedPods': 4})]
    rows = ops.pdb_rows(assets)
    # The same seven columns as the cluster rows (one table, one CSV header): the budget's identity in Node Pool, its spec and status in Detail.
    assert [(r['Node Pool'], r['Issue'], r['_status']) for r in rows] == [
        ('payments/api-pdb', 'PodDisruptionBudget can never be satisfied.', AR), ('web/frontend-pdb', 'PodDisruptionBudget allows no disruption right now.', IR)]
    assert rows[0]['Detail'] == ('maxUnavailable: 0 · disruptions allowed 0 · 2 of 2 pods healthy: No pod of this workload may ever be evicted: '
                                 'node drains stall (GKE waits up to an hour per node), scale-down never happens.')
    assert rows[1]['Detail'] == 'minAvailable: 2 · disruptions allowed 0 · 2 of 3 pods healthy: Allows no disruption right now: 2 of 3 pods healthy, a drain would block today.'
    assert rows[0]['Fix'] == 'kubectl -n payments edit pdb api-pdb  # maxUnavailable: 1, or run more replicas than the budget protects'
    assert (rows[0]['Project'], rows[0]['Cluster'], rows[0]['Location']) == ('p1', 'cluster-stark', 'asia-south1')
    assert {tuple(sorted(r)) for r in rows} == {tuple(sorted(ops.upgrade_readiness_rows(fact(production_cluster()), NOW)[0]))}  # one shape
    assert ops.is_system_namespace('config-management-system') and not ops.is_system_namespace('payments')


# --- observability -------------------------------------------------------------------------------------------------

# --- cluster health (v20.5) ---------------------------------------------------------------------------------------

def ca_b64(days_left):
    """A cluster CA (base64 PEM, as ``masterAuth.clusterCaCertificate`` carries it) that expires ``days_left`` days from NOW."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test-cluster-ca')])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
                   .not_valid_before(NOW - timedelta(days=1825)).not_valid_after(NOW + timedelta(days=days_left)).sign(key, hashes.SHA256()))
    return base64.b64encode(certificate.public_bytes(serialization.Encoding.PEM)).decode()


def test_ca_expiry_reads_the_clusters_own_certificate_and_never_invents_one():
    expires = ops.ca_expiry({'masterAuth': {'clusterCaCertificate': ca_b64(40)}})
    assert expires == NOW + timedelta(days=40)
    assert ops.ca_expiry({'masterAuth': {'clusterCaCertificate': 'c3ludGhldGlj'}}) is None  # the synthetic placeholder of v17.1: not a certificate
    assert ops.ca_expiry({'masterAuth': {}}) is None and ops.ca_expiry({}) is None
    assert ops.condition_code({'code': 'GCE_STOCKOUT', 'canonicalCode': 'RESOURCE_EXHAUSTED'}) == 'GCE_STOCKOUT'
    assert ops.condition_code({'code': 'UNKNOWN', 'canonicalCode': 'FAILED_PRECONDITION'}) == 'FAILED_PRECONDITION' and ops.condition_code({}) == 'UNKNOWN'


def test_cluster_health_rows_states_conditions_the_ca_and_an_alpha_cluster():
    def rows_of(**overrides):
        return [(r['Component'], r['Issue'], r['_status']) for r in ops.cluster_health_rows(fact(ready_cluster(**overrides)), NOW)]
    assert rows_of() == [] and rows_of(masterAuth={'clusterCaCertificate': ca_b64(3000)}) == []  # RUNNING, no condition, a CA good for years: nothing to say
    assert rows_of(status='DEGRADED', statusMessage='A node pool failed to reach the control plane.') == [('(cluster)', 'Cluster degraded.', AR)]
    assert rows_of(status='RECONCILING') == [('(cluster)', 'Cluster reconciling.', INFO)]
    assert rows_of(conditions=[{'code': 'GKE_SERVICE_ACCOUNT_DELETED', 'message': 'The service agent was deleted.'}]) == [('(cluster)', 'Cluster condition GKE_SERVICE_ACCOUNT_DELETED.', AR)]
    pools = [{'name': 'default-pool', 'status': 'RUNNING_WITH_ERROR', 'statusMessage': 'Some nodes failed to register.', 'version': '1.32.13-gke.2662000',
              'conditions': [{'code': 'GCE_STOCKOUT', 'canonicalCode': 'RESOURCE_EXHAUSTED', 'message': 'No capacity for e2-standard-4 in asia-south1-b.'}],
              'management': {'autoUpgrade': True}, 'upgradeSettings': {'maxSurge': 1, 'strategy': 'SURGE'}}]
    assert rows_of(nodePools=pools) == [('default-pool', 'Node pool running with error.', AR), ('default-pool', 'Node pool condition GCE_STOCKOUT.', IR)]
    rows = ops.cluster_health_rows(fact(ready_cluster(nodePools=pools)), NOW)
    assert rows[0]['Detail'] == 'Some nodes failed to register.' and rows[1]['Fix'].startswith('wait, or move the pool')
    assert rows_of(masterAuth={'clusterCaCertificate': ca_b64(40)}) == [('(cluster)', 'Control-plane CA expires within 90 days.', AR)]
    assert rows_of(masterAuth={'clusterCaCertificate': ca_b64(300)}) == [('(cluster)', 'Control-plane CA expires within a year.', IR)]
    assert rows_of(masterAuth={'clusterCaCertificate': ca_b64(-3)}) == [('(cluster)', 'Control-plane CA expired.', AR)]
    ca = ops.cluster_health_rows(fact(ready_cluster(masterAuth={'clusterCaCertificate': ca_b64(40)})), NOW)[0]
    assert ca['Detail'].startswith(f'The cluster CA is valid until {(NOW + timedelta(days=40)):%Y-%m-%d} (expires in 40 day(s)): past that date nodes and clients can no longer authenticate')
    assert ca['Fix'] == ('gcloud container clusters update cluster-stark --location=asia-south1 --project=p1 --start-credential-rotation && '
                         'gcloud container clusters get-credentials cluster-stark --location=asia-south1 --project=p1  # on every client, then: '
                         'gcloud container clusters update cluster-stark --location=asia-south1 --project=p1 --complete-credential-rotation')
    assert rows_of(enableKubernetesAlpha=True, expireTime=stamp(20)) == [('(cluster)', 'Alpha cluster.', INFO)]
    assert ops.cluster_health_rows(fact(ready_cluster(enableKubernetesAlpha=True, expireTime=stamp(20))), NOW)[0]['Detail'].startswith(f'Alpha clusters are deleted automatically — this one on {(NOW + timedelta(days=20)):%Y-%m-%d}')
    assert ops.HEALTH_ALL_CLEAR.startswith('Every cluster and node pool under the scope is RUNNING') and ops.CLUSTER_HEALTH_CHECK in ops.GKE_OPERATIONS_CHECKS


# --- workloads without a budget (v20.5) -----------------------------------------------------------------------------

def test_workload_facts_and_selectors():
    fact = ops.workload_facts(workload_asset('payments', 'api', 3, {'app': 'api', 'tier': 'web'}, kind='StatefulSet'))
    assert (fact['project_id'], fact['location'], fact['cluster'], fact['namespace'], fact['kind'], fact['name'], fact['replicas']) == ('p1', 'asia-south1', 'cluster-stark', 'payments', 'StatefulSet', 'api', 3)
    assert fact['labels'] == {'app': 'api', 'tier': 'web'} and ops.workload_facts(pdb_asset('payments', 'api-pdb', {'maxUnavailable': 1})) is None
    assert ops.is_pdb_asset(pdb_asset('x', 'y', {})) and not ops.is_pdb_asset(workload_asset('x', 'y', 2, {}))
    labels = {'app': 'api', 'tier': 'web'}
    assert ops.selector_matches({'matchLabels': {'app': 'api'}}, labels) and not ops.selector_matches({'matchLabels': {'app': 'worker'}}, labels)
    assert not ops.selector_matches({}, labels) and not ops.selector_matches(None, labels)  # an empty selector names no pods
    assert ops.selector_matches({'matchExpressions': [{'key': 'app', 'operator': 'In', 'values': ['api', 'web']}]}, labels)
    assert not ops.selector_matches({'matchExpressions': [{'key': 'app', 'operator': 'NotIn', 'values': ['api']}]}, labels)
    assert ops.selector_matches({'matchExpressions': [{'key': 'tier', 'operator': 'Exists'}]}, labels) and not ops.selector_matches({'matchExpressions': [{'key': 'tier', 'operator': 'DoesNotExist'}]}, labels)
    assert not ops.selector_matches({'matchLabels': {'app': 'api'}, 'matchExpressions': [{'key': 'zone', 'operator': 'Exists'}]}, labels)  # both must hold


def test_workload_budget_rows_name_the_uncovered_multi_replica_workloads_per_cluster():
    assets = [pdb_asset('payments', 'api-pdb', {'maxUnavailable': 1, 'selector': {'matchLabels': {'app': 'api'}}}),
              workload_asset('payments', 'api', 3, {'app': 'api'}),  # covered
              workload_asset('payments', 'worker', 2, {'app': 'worker'}),  # not covered
              workload_asset('payments', 'cron', 1, {'app': 'cron'}),  # one replica: not judged
              workload_asset('kube-system', 'kube-dns', 2, {'k8s-app': 'kube-dns'}),  # Google's namespace
              workload_asset('search', 'index', 2, {'app': 'index'}, kind='StatefulSet'),  # another namespace, no budget at all
              workload_asset('web', 'front', 4, {'app': 'front'}, cluster='other', location='europe-west1'),
              pdb_asset('search', 'wide', {'minAvailable': 1, 'selector': {'matchExpressions': [{'key': 'app', 'operator': 'In', 'values': ['index']}]}}, cluster='other')]  # another cluster's budget
    rows = ops.workload_budget_rows(assets)
    assert [(r['Cluster'], r['Location'], r['Node Pool'], r['Issue'], r['_status']) for r in rows] == [
        ('cluster-stark', 'asia-south1', '(workloads)', 'No PodDisruptionBudget on 2 multi-replica workloads.', IR),
        ('other', 'europe-west1', '(workloads)', 'No PodDisruptionBudget on 1 multi-replica workload.', IR)]
    assert rows[0]['Detail'] == 'payments/worker (Deployment, 2 replicas), search/index (StatefulSet, 2 replicas): a node upgrade or a scale-down may evict every replica of each at once.'
    assert rows[0]['Fix'] == 'kubectl -n payments create pdb worker-pdb --selector=app=worker --min-available=1  # one budget per workload, with its own selector'
    many = [workload_asset('shop', f'svc-{i:02d}', 2, {'app': f'svc-{i:02d}'}) for i in range(13)]
    row = ops.workload_budget_rows(many)[0]
    assert row['Issue'] == 'No PodDisruptionBudget on 13 multi-replica workloads.' and row['Detail'].count('shop/svc-') == 10 and ' and 3 more: ' in row['Detail']
    assert ops.workload_budget_rows([workload_asset('payments', 'api', 3, {'app': 'api'}), pdb_asset('payments', 'api-pdb', {'maxUnavailable': 1, 'selector': {'matchLabels': {'app': 'api'}}})]) == []
    assert ops.workload_budget_rows([]) == [] and ops.BUDGET_LISTING == ['policy.k8s.io/PodDisruptionBudget', 'apps.k8s.io/Deployment', 'apps.k8s.io/StatefulSet']


def test_observability_issues():
    assert [(s, st) for s, _, _, st in ops.observability_issues(production_cluster())] == [('Control-plane metrics', IR)]
    assert ops.observability_issues(ready_cluster()) == []
    bare = production_cluster(monitoringConfig={'componentConfig': {'enableComponents': []}, 'managedPrometheusConfig': {}}, addonsConfig={})
    issues = ops.observability_issues(bare)
    assert [(s, st) for s, _, _, st in issues] == [('System metrics', AR), ('Control-plane metrics', IR), ('Managed Service for Prometheus', IR), ('NodeLocal DNSCache', IR)]
    assert issues[0][2] == '--monitoring=SYSTEM,API_SERVER,SCHEDULER,CONTROLLER_MANAGER'
    # The fix keeps what is on; the legacy monitoringService field is read when the new config is absent.
    assert ops.gcloud_monitoring({'SYSTEM_COMPONENTS', 'POD', 'HPA'}) == '--monitoring=SYSTEM,API_SERVER,SCHEDULER,CONTROLLER_MANAGER,HPA,POD'
    legacy_off = production_cluster(monitoringConfig={}, monitoringService='none')
    legacy_on = production_cluster(monitoringConfig={}, monitoringService='monitoring.googleapis.com/kubernetes')
    assert ops.monitoring_components(legacy_off) == set() and ops.monitoring_components(legacy_on) == {'SYSTEM_COMPONENTS'}
    # Autopilot: Managed Prometheus and the DNS cache are Google's.
    auto = ops.observability_issues(production_cluster(autopilot={'enabled': True}, monitoringConfig={'componentConfig': {'enableComponents': ['SYSTEM_COMPONENTS']}}, addonsConfig={}))
    assert [s for s, _, _, _ in auto] == ['Control-plane metrics']


def test_worst_status_knows_informational():
    assert ops.worst_status([]) == C
    assert ops.worst_status([{'_status': INFO}]) == INFO
    assert ops.worst_status([{'_status': INFO}, {'_status': IR}]) == IR
    assert ops.worst_status([{'_status': IR}, {'_status': AR}, {'_status': INFO}]) == AR


# --- the check end to end ------------------------------------------------------------------------------------------

def cluster_asset(data, project='p1'):
    return SimpleNamespace(name=f'//container.googleapis.com/projects/{project}/locations/{data["location"]}/clusters/{data["name"]}',
                           resource=SimpleNamespace(data=data, parent='//cloudresourcemanager.googleapis.com/projects/111'), ancestors=['projects/111'])


class FakeContainer:
    """``container.projects().locations().clusters().list(parent=...).execute()``: fresh clusters per project, or an error."""
    def __init__(self, by_project=None, error=None):
        self.by_project, self.error, self.parents = by_project or {}, error, []

    def projects(self):
        return self

    def locations(self):
        return self

    def clusters(self):
        return self

    def list(self, parent):
        self.parents.append(parent)
        if self.error:
            raise self.error
        return SimpleNamespace(execute=lambda: {"clusters": self.by_project.get(parent.split("/")[1], [])})


def test_the_check_writes_both_records_from_two_listings(gcp, monkeypatch):
    listings = []
    monkeypatch.setattr(ops.gcp, 'api_build', lambda *args, **kwargs: FakeContainer({'p1': [production_cluster()]}))

    class Assets:
        def list_assets(self, request):
            listings.append((request['parent'], tuple(request['asset_types'])))
            if request['asset_types'] == ['container.googleapis.com/Cluster']:
                return [cluster_asset(production_cluster()), cluster_asset(ready_cluster(name='ready', status='STOPPING'))]
            if request['asset_types'] == ops.BUDGET_LISTING:  # v20.5: the budgets and the workloads in one listing
                return [pdb_asset('payments', 'api-pdb', {'maxUnavailable': 0, 'selector': {'matchLabels': {'app': 'api'}}}, {'disruptionsAllowed': 0, 'expectedPods': 2}),
                        pdb_asset('kube-system', 'kube-dns-pdb', {'maxUnavailable': 0}), workload_asset('payments', 'api', 2, {'app': 'api'}),  # covered by api-pdb
                        workload_asset('payments', 'worker', 2, {'app': 'worker'})]  # no budget
            return []  # v20.5: the plans and backups (none here: the production cluster has no agent)
    monkeypatch.setattr(ops.gcp, 'asset_client', lambda credentials=None: Assets())
    sink = Sink()
    ops.check_gke_operations('organization', '987654321', JOB, sink=sink, now=NOW)
    assert listings == [('organizations/987654321', ('container.googleapis.com/Cluster',)), ('organizations/987654321', tuple(ops.BUDGET_LISTING)),
                        ('organizations/987654321', ('gkebackup.googleapis.com/BackupPlan', 'gkebackup.googleapis.com/Backup'))]  # v20.5: the workloads in the budget listing; the plans and backups (the fake has no search index)
    records = sink.by_check()
    readiness = records['GKE Upgrade Readiness']
    assert readiness['Status'] == AR and [(r['Cluster'], r['Issue'][:23]) for r in readiness['Finding']] == [
        ('cluster-stark', 'No maintenance window.'), ('cluster-stark', 'Upgrade notifications o'), ('cluster-stark', 'PodDisruptionBudget can'), ('cluster-stark', 'No PodDisruptionBudget ')]
    assert readiness['Finding'][3]['Detail'].startswith('payments/worker (Deployment, 2 replicas): a node upgrade')  # v20.5: api is covered, worker is not
    assert all('_status' not in r for r in readiness['Finding']) and 'Fix' in readiness['Finding'][2]
    observability = records['GKE Observability']
    assert observability['Status'] == IR and [(r['Signal'], r['State'][:3]) for r in observability['Finding']] == [('Control-plane metrics', 'off')]
    assert records['GKE Cluster Health'] == {'Check': 'GKE Cluster Health', 'Finding': [{'Status': ops.HEALTH_ALL_CLEAR}], 'Status': C}  # v20.5: the third record, same facts
    coverage = records['GKE Backup Coverage']  # v20.5: the fourth — the production cluster runs no Backup for GKE agent
    assert coverage['Status'] == INFO and [(r['Cluster'], r['Plan'], r['Issue']) for r in coverage['Finding']] == [('cluster-stark', '—', 'Backup for GKE agent off.')]
    assert coverage['Finding'][0]['Fix'] == 'gcloud container clusters update cluster-stark --location=asia-south1 --project=p1 --update-addons=BackupRestore=ENABLED'
    assert sink.not_checked() == []


def test_the_fresh_cluster_state_comes_from_the_gke_api(gcp, monkeypatch):
    """The inventory's copy of a cluster can lag a maintenance-policy change by hours: the GKE API's listing wins, per project;
    a project whose listing fails keeps the inventory copy and is noted."""
    class Assets:
        def list_assets(self, request):
            if request['asset_types'] == ['container.googleapis.com/Cluster']:
                return [cluster_asset(production_cluster()), cluster_asset(production_cluster(name='other'), project='p2')]
            return []
    monkeypatch.setattr(ops.gcp, 'asset_client', lambda credentials=None: Assets())
    container = FakeContainer({'p1': [ready_cluster()], 'p2': []})  # p1: the window and the notifications were set since the inventory looked
    monkeypatch.setattr(ops.gcp, 'api_build', lambda *args, **kwargs: container)
    sink = Sink()
    ops.check_gke_operations('organization', '987654321', JOB, sink=sink, now=NOW)
    assert sorted(container.parents) == ['projects/p1/locations/-', 'projects/p2/locations/-']
    rows = sink.by_check()['GKE Upgrade Readiness']['Finding']
    assert [(r['Cluster'], r['Issue']) for r in rows] == [('other', 'No maintenance window.'), ('other', 'Upgrade notifications off.')]  # p1 is clean now; p2's copy stands
    assert sink.not_checked() == []
    monkeypatch.setattr(ops.gcp, 'api_build', lambda *args, **kwargs: FakeContainer(error=RuntimeError('403 container.clusters.list denied')))
    sink = Sink()
    ops.check_gke_operations('organization', '987654321', JOB, sink=sink, now=NOW)
    assert len(sink.by_check()['GKE Upgrade Readiness']['Finding']) == 4  # the inventory copies of both clusters
    assert [(r['Project'], r['Skipped check'].split(' (')[0]) for r in sink.not_checked()] == [('p1', 'GKE Upgrade Readiness'), ('p2', 'GKE Upgrade Readiness')]
    assert 'inventory copy' in sink.not_checked()[0]['Skipped check']


def test_the_check_without_clusters_and_with_a_failed_budget_listing(gcp, monkeypatch):
    monkeypatch.setattr(ops.gcp, 'api_build', lambda *args, **kwargs: FakeContainer())

    class Empty:
        def list_assets(self, request):
            return []
    monkeypatch.setattr(ops.gcp, 'asset_client', lambda credentials=None: Empty())
    sink = Sink()
    ops.check_gke_operations('project', 'p1', JOB, sink=sink, now=NOW)
    records = sink.by_check()
    assert records['GKE Upgrade Readiness'] == {'Check': 'GKE Upgrade Readiness', 'Finding': [{'Status': ops.UPGRADE_ALL_CLEAR}], 'Status': C}
    assert records['GKE Observability']['Status'] == C
    assert records['GKE Backup Coverage'] == {'Check': 'GKE Backup Coverage', 'Finding': [{'Status': 'No GKE cluster under the scope.'}], 'Status': C}  # v20.5: no cluster, no plan read

    class Flaky:
        def list_assets(self, request):
            if request['asset_types'] == ops.BUDGET_LISTING:
                raise RuntimeError('403 the inventory may not be read')
            return [cluster_asset(ready_cluster())] if request['asset_types'] == ['container.googleapis.com/Cluster'] else []
    monkeypatch.setattr(ops.gcp, 'asset_client', lambda credentials=None: Flaky())
    sink = Sink()
    ops.check_gke_operations('folder', '42', JOB, sink=sink, now=NOW)
    assert sink.by_check()['GKE Upgrade Readiness']['Status'] == C  # the cluster rows stand
    assert [(r['Project'], r['Skipped check']) for r in sink.not_checked()] == [('folders/42', 'GKE Upgrade Readiness (PodDisruptionBudgets and workloads (the drain and budget rules could not be applied))')]

    class Down:
        def list_assets(self, request):
            raise RuntimeError('503 inventory unavailable')
    monkeypatch.setattr(ops.gcp, 'asset_client', lambda credentials=None: Down())
    sink = Sink()
    ops.check_gke_operations('organization', '1', JOB, sink=sink, now=NOW)
    assert {name: record['Status'] for name, record in sink.by_check().items()} == {'GKE Upgrade Readiness': 'Error', 'GKE Observability': 'Error', 'GKE Cluster Health': 'Error', 'GKE Backup Coverage': 'Error'}


# --- the hardening additions draw their line at 18.2 ---------------------------------------------------------------

def test_hardening_additions_and_the_rule_changed_line():
    cluster = production_cluster(networkConfig={'enableIntraNodeVisibility': False}, shieldedNodes={'enabled': True}, privateClusterConfig={'enablePrivateNodes': True},
                                 binaryAuthorization={'enabled': True}, securityPostureConfig={'mode': 'BASIC', 'vulnerabilityMode': 'VULNERABILITY_BASIC'},
                                 databaseEncryption={'state': 'ENCRYPTED'}, networkPolicy={'enabled': True})
    cluster['nodePools'][0]['config']['imageType'] = 'COS_CONTAINERD'
    assert [(p, i) for p, i, _ in hardening_issues(cluster)] == [
        ('', 'Intra-node visibility off: pod-to-pod traffic on one node is invisible to VPC flow logs and firewall rules.')]
    assert RESHAPED_CHECKS['GKE Node Hardening'] == ('18.2', RULE_CHANGED)
    assert 'GKE Upgrade Readiness' not in RESHAPED_CHECKS and 'GKE Observability' not in RESHAPED_CHECKS  # new checks: "new check" by the existing rule
