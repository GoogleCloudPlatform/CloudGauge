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
"""
v20.2 — Post-quantum readiness: the rules of ``app.checks.pqc`` (Post-Quantum Key Exchange, Post-Quantum Signatures) on fixtures of the
shapes Asset Inventory returns (confirmed against a sandbox on 2026-12-17: an SSL policy at DEFERRED, self-signed RSA-2048 / RSA-3072 /
P-256 certificates, a Certificate Manager certificate, a DevOps CA, Cloud KMS versions on RSA-OAEP, P-256, HMAC-SHA1, ML-DSA-65 and
X-Wing), and the check end to end.
"""
import re
import threading
import time
from types import SimpleNamespace

from app.checks import pqc, registry
from app.checks.categories import CATEGORY_MAP
from app.checks.network_edge import by_kind
from app.reporting.changes import RESHAPED_CHECKS
from app.synthetic.certificates import P256_PEM, P384_PEM, RSA_2048_PEM, RSA_3072_PEM

JOB = 'job-202'
AR, IR, INFO, C = 'Action Required', 'Investigation Recommended', 'Informational', 'Compliant'
PROJECT = 'stark-edge-prod'
COMPUTE = f'https://www.googleapis.com/compute/v1/projects/{PROJECT}'
RING = f'projects/{PROJECT}/locations/asia-south1/keyRings/ring-main'


class Sink:
    def __init__(self):
        self.records = []

    def write_finding(self, job_id, name, record):
        assert job_id == JOB
        self.records.append((name, record))

    def by_check(self):
        return {record['Check']: record for _, record in self.records}


class Inventory:
    def __init__(self, assets=(), error=None):
        self.assets, self.error, self.requests = list(assets), error, []

    def list_assets(self, request):
        self.requests.append(request)
        if self.error:
            raise self.error
        return list(self.assets)


def asset(service, path, data, project=PROJECT):
    return SimpleNamespace(name=f'//{service}.googleapis.com/projects/{project}/{path}', resource=SimpleNamespace(data=data))


def compute(path, data):
    return asset('compute', path, {'selfLink': f'{COMPUTE}/{path}', **data})


def forwarding(name, proxy_kind, proxy, port=443, scheme='EXTERNAL_MANAGED', region=None):
    where = f'regions/{region}' if region else 'global'
    return compute(f'{where}/forwardingRules/{name}', {'name': name, 'loadBalancingScheme': scheme, 'portRange': f'{port}-{port}', 'target': f'{COMPUTE}/{where}/{proxy_kind}/{proxy}'})


def https_proxy(name, policy=None, certificates=(), url_map='edge-map', region=None, certificate_map=None, cm_certificates=()):
    where = f'regions/{region}' if region else 'global'
    data = {'name': name, 'urlMap': f'{COMPUTE}/{where}/urlMaps/{url_map}', 'sslCertificates': [f'{COMPUTE}/{where}/sslCertificates/{c}' for c in certificates]
            + [f'//certificatemanager.googleapis.com/projects/{PROJECT}/locations/{region or "global"}/certificates/{c}' for c in cm_certificates]}
    if policy:
        data['sslPolicy'] = f'{COMPUTE}/{where}/sslPolicies/{policy}'
    if certificate_map:
        data['certificateMap'] = f'https://certificatemanager.googleapis.com/v1/projects/{PROJECT}/locations/global/certificateMaps/{certificate_map}'
    return compute(f'{where}/targetHttpsProxies/{name}', data)


def ssl_proxy(name, policy=None, certificates=()):
    data = {'name': name, 'service': f'{COMPUTE}/global/backendServices/tcp-bes', 'sslCertificates': [f'{COMPUTE}/global/sslCertificates/{c}' for c in certificates]}
    if policy:
        data['sslPolicy'] = f'{COMPUTE}/global/sslPolicies/{policy}'
    return compute(f'global/targetSslProxies/{name}', data)


def policy(name, minimum='TLS_1_2', profile='MODERN', pq=None, region=None):
    where = f'regions/{region}' if region else 'global'
    data = {'name': name, 'minTlsVersion': minimum, 'profile': profile}
    if pq:
        data['postQuantumKeyExchange'] = pq
    return compute(f'{where}/sslPolicies/{name}', data)


def url_map(name, default, paths=()):
    return compute(f'global/urlMaps/{name}', {'name': name, 'defaultService': f'{COMPUTE}/global/backendServices/{default}',
                                              'pathMatchers': [{'name': 'm', 'defaultService': f'{COMPUTE}/global/backendServices/{default}',
                                                                'pathRules': [{'paths': ['/x/*'], 'service': f'{COMPUTE}/global/backendServices/{s}'} for s in paths]}]})


def backend(name, logging=True, optional=None, fields=(), protocol='HTTPS', scheme='EXTERNAL_MANAGED'):
    log = {'enable': logging}
    if optional:
        log['optionalMode'] = optional
    if fields:
        log['optionalFields'] = list(fields)
    return compute(f'global/backendServices/{name}', {'name': name, 'loadBalancingScheme': scheme, 'protocol': protocol, 'logConfig': log})


def certificate(name, pem, kind='SELF_MANAGED', region=None):
    where = f'regions/{region}' if region else 'global'
    data = {'name': name, 'type': kind, 'expireTime': '2027-06-30T00:00:00.000-07:00'}
    if kind == 'MANAGED':
        data['managed'] = {'domains': ['www.example'], 'status': 'ACTIVE'}
    else:
        data['certificate'] = pem
    return compute(f'{where}/sslCertificates/{name}', data)


def cm_certificate(name, pem, managed=False, location='global'):
    full = f'projects/{PROJECT}/locations/{location}/certificates/{name}'
    data = {'name': full, 'pemCertificate': pem, 'expireTime': '2027-03-01T10:00:00Z'}
    data.update({'managed': {'domains': ['app.example'], 'state': 'ACTIVE'}} if managed else {'selfManaged': {}})
    return asset('certificatemanager', f'locations/{location}/certificates/{name}', data)


def cm_entry(map_name, name, certificates, hostname=None, number='385964405060'):
    """A certificate map entry as the inventory shows it (2026-12-28): the certificates by **project number**, a hostname unless it is the primary entry."""
    path = f'locations/global/certificateMaps/{map_name}/certificateMapEntries/{name}'
    data = {'name': f'projects/{PROJECT}/{path}', 'certificates': [f'projects/{number}/locations/global/certificates/{c}' for c in certificates], 'state': 'ACTIVE'}
    data.update({'hostname': hostname} if hostname else {'matcher': 'PRIMARY'})
    return asset('certificatemanager', path, data)


def authority(name, algorithm=None, state='ENABLED', kms_version=None, pem_chain=None, kind='SELF_SIGNED', pool='pool-main'):
    full = f'projects/{PROJECT}/locations/asia-south1/caPools/{pool}/certificateAuthorities/{name}'
    data = {'name': full, 'type': kind, 'tier': 'DEVOPS', 'state': state}
    if algorithm:
        data['keySpec'] = {'algorithm': algorithm}
    elif kms_version:
        data['keySpec'] = {'cloudKmsKeyVersion': kms_version}
    if pem_chain:
        data['pemCaCertificates'] = list(pem_chain)
    return asset('privateca', f'locations/asia-south1/caPools/{pool}/certificateAuthorities/{name}', data)


def version(key_name, number, algorithm, state='ENABLED'):
    return asset('cloudkms', f'locations/asia-south1/keyRings/ring-main/cryptoKeys/{key_name}/cryptoKeyVersions/{number}',
                 {'name': f'{RING}/cryptoKeys/{key_name}/cryptoKeyVersions/{number}', 'algorithm': algorithm, 'state': state, 'protectionLevel': 'SOFTWARE'})


def rows_by_issue(rows):
    return [(r['Resource'], r['Issue'], r['_status']) for r in rows]


# --- facts ----------------------------------------------------------------------------------------------------------------------------

def test_certificate_keys_are_read_from_the_pem_and_judged_against_the_floor():
    assert pqc.certificate_key(RSA_2048_PEM) == ('RSA-2048', True) and pqc.certificate_key(RSA_3072_PEM) == ('RSA-3072', False)
    assert pqc.certificate_key(P256_PEM) == ('ECDSA P-256', True) and pqc.certificate_key(P384_PEM) == ('ECDSA P-384', False)
    assert pqc.certificate_key('') is None and pqc.certificate_key('-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----') is None
    assert pqc.certificate_key(RSA_2048_PEM + P384_PEM) == ('RSA-2048', True)  # a chain: the leaf comes first
    assert pqc.tls_label('TLS_1_2') == '1.2' and pqc.tls_label(None) == '1.0'


def test_kms_keys_are_judged_by_their_enabled_versions_only():
    grouped = by_kind([version('wrap', 1, 'RSA_DECRYPT_OAEP_2048_SHA256'), version('wrap', 2, 'RSA_DECRYPT_OAEP_3072_SHA256'),
                       version('wrap', 3, 'RSA_DECRYPT_OAEP_2048_SHA256', 'DESTROYED'), version('gone', 1, 'EC_SIGN_P256_SHA256', 'DESTROYED'),
                       version('off', 1, 'HMAC_SHA1', 'DISABLED'), version('pq', 1, 'PQ_SIGN_ML_DSA_65')])
    keys = pqc.kms_keys(grouped)
    assert sorted(keys) == [f'{PROJECT}/asia-south1/ring-main/pq', f'{PROJECT}/asia-south1/ring-main/wrap']  # gone and off: no enabled version
    wrap = keys[f'{PROJECT}/asia-south1/ring-main/wrap']
    assert wrap['algorithms'] == {'RSA_DECRYPT_OAEP_2048_SHA256': ['1'], 'RSA_DECRYPT_OAEP_3072_SHA256': ['2']} and wrap['ring'] == 'ring-main' and wrap['location'] == 'asia-south1'
    assert pqc.describe_versions(wrap, pqc.CLASSICAL_ENCRYPTION) == '2 enabled versions on RSA_DECRYPT_OAEP_2048_SHA256, RSA_DECRYPT_OAEP_3072_SHA256'
    assert pqc.version_algorithms(grouped)[f'{PROJECT}/locations/asia-south1/keyRings/ring-main/cryptoKeys/pq/cryptoKeyVersions/1'] == 'PQ_SIGN_ML_DSA_65'


# --- Post-Quantum Key Exchange --------------------------------------------------------------------------------------------------------

def test_a_deferred_policy_is_action_required_and_a_tls12_floor_an_investigation():
    grouped = by_kind([
        forwarding('fr-deferred', 'targetHttpsProxies', 'px-deferred'), https_proxy('px-deferred', 'deferred'), policy('deferred', pq='DEFERRED'),
        forwarding('fr-modern', 'targetHttpsProxies', 'px-modern'), https_proxy('px-modern', 'modern'), policy('modern'),  # MODERN 1.2, no setting: DEFAULT
        forwarding('fr-bare', 'targetHttpsProxies', 'px-bare'), https_proxy('px-bare'),  # no policy at all
        forwarding('fr-ready', 'targetHttpsProxies', 'px-ready', port=8443), https_proxy('px-ready', 'strict'), policy('strict', 'TLS_1_3', 'RESTRICTED', 'ENABLED'),
        forwarding('fr-ssl', 'targetSslProxies', 'px-ssl'), ssl_proxy('px-ssl', 'deferred'),
        forwarding('fr-internal', 'targetHttpsProxies', 'px-internal', scheme='INTERNAL_MANAGED'), https_proxy('px-internal', 'deferred'),  # internal: not judged
        forwarding('fr-regional', 'targetHttpsProxies', 'px-regional', region='asia-south1'), https_proxy('px-regional', 'r-deferred', region='asia-south1'),
        policy('r-deferred', pq='DEFERRED', region='asia-south1')])
    rows = pqc.key_exchange_rows(grouped)
    assert rows_by_issue(rows) == [
        ('fr-deferred → px-deferred', 'Post-quantum key exchange deferred.', AR), ('fr-modern → px-modern', 'TLS 1.2 still accepted at the edge.', IR),
        ('fr-bare → px-bare', 'TLS 1.2 still accepted at the edge.', IR), ('fr-ssl → px-ssl', 'Post-quantum key exchange deferred.', AR),
        ('fr-regional → px-regional', 'Post-quantum key exchange deferred.', AR), ('external edge', 'Hybrid key exchange already on.', INFO)]
    assert rows[0]['Fix'] == f'gcloud compute ssl-policies update deferred --post-quantum-key-exchange=ENABLED --global --project={PROJECT}'
    assert 'every session on port 443 negotiates a classical key exchange' in rows[0]['Detail']
    assert rows[1]['Detail'].startswith('SSL policy modern allows TLS 1.2 and up; the hybrid key exchange is TLS 1.3-only')
    assert rows[1]['Fix'].startswith('gcloud compute ssl-policies create tls13-pq --profile=RESTRICTED --min-tls-version=1.3 --post-quantum-key-exchange=ENABLED --global')
    assert 'gcloud compute target-https-proxies update px-modern --ssl-policy=tls13-pq --global' in rows[1]['Fix']
    assert rows[2]['Detail'].startswith('no SSL policy: the default allows TLS 1.0 and up')
    assert 'target-ssl-proxies' in rows[3]['Fix'] or rows[3]['Fix'].startswith('gcloud compute ssl-policies update deferred')
    assert rows[4]['Fix'] == f'gcloud compute ssl-policies update r-deferred --post-quantum-key-exchange=ENABLED --region=asia-south1 --project={PROJECT}'
    assert rows[5]['Project'] == '—' and rows[5]['Detail'].startswith('1 of 6 external HTTPS/SSL endpoints negotiate X25519MLKEM768 with TLS 1.3 clients')
    assert pqc.key_exchange_all_clear(6).startswith('All 6 external HTTPS/SSL endpoints negotiate the hybrid post-quantum key exchange')
    assert pqc.key_exchange_all_clear(0) == 'No external HTTPS or SSL endpoint under the scope, and no Cloud KMS key encrypts with a classical algorithm.'


def test_the_tls_fields_row_covers_the_backend_services_an_external_https_endpoint_routes_to():
    grouped = by_kind([
        forwarding('fr', 'targetHttpsProxies', 'px'), https_proxy('px', 'strict'), policy('strict', 'TLS_1_3', 'RESTRICTED', 'ENABLED'), url_map('edge-map', 'bes-plain', ['bes-custom', 'bes-all', 'bes-off', 'bes-partial']),
        backend('bes-plain'),  # logging on, EXCLUDE_ALL_OPTIONAL by default
        backend('bes-custom', optional='CUSTOM', fields=('tls.protocol', 'tls.cipher', 'orca.cpu_utilization')),
        backend('bes-all', optional='INCLUDE_ALL_OPTIONAL'), backend('bes-off', logging=False), backend('bes-partial', optional='CUSTOM', fields=('tls.protocol',)),
        backend('bes-unrouted'),  # external but no HTTPS endpoint routes to it
        backend('bes-internal', scheme='INTERNAL_MANAGED'), backend('tcp-bes', protocol='TCP')])
    rows = pqc.key_exchange_rows(grouped)
    assert rows_by_issue(rows) == [('bes-plain', 'TLS fields not logged.', INFO), ('bes-off', 'TLS fields not logged.', INFO), ('bes-partial', 'TLS fields not logged.', INFO),
                                   ('external edge', 'Hybrid key exchange already on.', INFO)]
    assert rows[0]['Fix'] == f'gcloud compute backend-services update bes-plain --enable-logging --logging-optional=CUSTOM --logging-optional-fields=tls.protocol,tls.cipher --global --project={PROJECT}'
    assert rows[1]['Detail'].startswith('backend service bes-off: logging is off') and '--logging-sample-rate=1' in rows[1]['Fix']
    assert 'the optional fields tls.protocol and tls.cipher are not logged' in rows[2]['Detail']


# --- the TLS 1.3 share (v20.4) ---------------------------------------------------------------------------------------------------------

SAMPLED_EDGE = [  # three endpoints below the floor that log the fields (bare: no policy; old: TLS 1.1; modern: TLS 1.2) and the ones the sample leaves alone
    forwarding('fr-modern', 'targetHttpsProxies', 'px-modern'), https_proxy('px-modern', 'modern'), policy('modern'),
    forwarding('fr-bare', 'targetHttpsProxies', 'px-bare'), https_proxy('px-bare'),
    forwarding('fr-old', 'targetHttpsProxies', 'px-old'), https_proxy('px-old', 'old'), policy('old', 'TLS_1_1', 'COMPATIBLE'),
    forwarding('fr-deferred', 'targetHttpsProxies', 'px-deferred'), https_proxy('px-deferred', 'deferred'), policy('deferred', pq='DEFERRED'),
    forwarding('fr-ready', 'targetHttpsProxies', 'px-ready'), https_proxy('px-ready', 'strict'), policy('strict', 'TLS_1_3', 'RESTRICTED', 'ENABLED'),
    forwarding('fr-quiet', 'targetHttpsProxies', 'px-quiet'), https_proxy('px-quiet', 'modern', url_map='quiet-map'),  # its only service logs no TLS field
    forwarding('fr-ssl', 'targetSslProxies', 'px-ssl'), ssl_proxy('px-ssl', 'modern'),
    url_map('edge-map', 'bes-plain', ['bes-custom']), url_map('quiet-map', 'bes-plain'), backend('bes-plain'), backend('bes-custom', optional='CUSTOM', fields=('tls.protocol', 'tls.cipher'))]


def entry(protocol, days_ago, cipher='TLS_AES_256_GCM_SHA384'):
    stamp = f'2026-12-{28 - days_ago:02d}T06:31:22.448877Z'
    return {'timestamp': stamp, 'jsonPayload': {'tls': {'protocol': protocol, 'cipher': cipher}} if protocol else {}}


class Logs:
    """``logging_api.entries().list(body=..., fields=...).execute()``: one answer per forwarding rule, an exception where the test plants one."""

    def __init__(self, answers):
        self.answers, self.requests, self.started = answers, [], []

    def entries(self):
        return self

    def list(self, body, fields=None):
        self.started.append(time.monotonic())
        self.requests.append((body, fields))
        rule = re.search(r'forwarding_rule_name="([^"]+)"', body['filter']).group(1)
        answer = self.answers.get(rule, {})
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(execute=lambda: answer)


def test_sample_candidates_are_the_https_endpoints_below_the_floor_that_log_the_fields_most_exposed_first():
    grouped = by_kind(SAMPLED_EDGE)
    assert [(rule['name'], proxy['name'], minimum) for rule, proxy, minimum in pqc.sample_candidates(grouped)] == [
        ('fr-bare', 'px-bare', 'TLS_1_0'), ('fr-old', 'px-old', 'TLS_1_1'), ('fr-modern', 'px-modern', 'TLS_1_2')]
    assert pqc.logs_tls_fields({'logConfig': {'enable': True, 'optionalMode': 'INCLUDE_ALL_OPTIONAL'}}) and not pqc.logs_tls_fields({'logConfig': {'enable': True}})
    assert not pqc.logs_tls_fields({'logConfig': {'enable': False, 'optionalMode': 'INCLUDE_ALL_OPTIONAL'}})
    assert pqc.sample_candidates(by_kind([])) == []


def test_read_sample_counts_one_page_of_the_endpoints_log_by_protocol():
    logs = Logs({'fr-bare': {'entries': [entry('TLSv1.3', 0), entry('TLSv1.3', 0), entry('TLSv1.2', 1), entry('TLSv1', 2), entry('TLSv1.3', 3), entry(None, 4)]}})
    sample = pqc.read_sample(logs, PROJECT, 'fr-bare', '2026-12-21T06:00:00Z')
    assert sample == {'counts': {'TLS 1.3': 3, 'TLS 1.2': 1, 'TLS 1.0': 1, 'unknown': 1}, 'since': '2026-12-24 06:31 UTC'}
    body, fields = logs.requests[0]
    assert body == {'resourceNames': [f'projects/{PROJECT}'], 'orderBy': 'timestamp desc', 'pageSize': 1000,
                    'filter': 'resource.type=("http_load_balancer" OR "http_external_regional_lb_rule") AND resource.labels.forwarding_rule_name="fr-bare" '
                              'AND jsonPayload.tls.protocol:* AND timestamp>="2026-12-21T06:00:00Z"'}
    assert fields == 'entries(timestamp,jsonPayload),nextPageToken'
    assert pqc.read_sample(Logs({'fr-bare': {}}), PROJECT, 'fr-bare', '2026-12-21T06:00:00Z') == {'counts': {}, 'since': ''}
    assert pqc.protocol_label('TLSv1.1') == 'TLS 1.1' and pqc.protocol_label('QUIC') == 'QUIC' and pqc.protocol_label(None) == 'unknown'
    assert [pqc.percent(n, 1000) for n in (0, 1, 10, 15, 991, 996, 1000)] == ['0%', '<1%', '1%', '2%', '99%', '>99%', '100%']


def test_share_sentence_says_what_the_sample_says():
    assert pqc.share_sentence(None) == pqc.MEASURE
    assert pqc.share_sentence({'skipped': True}) == 'Not sampled this scan: the scan samples the 100 most exposed endpoints that log the TLS fields.'
    assert pqc.share_sentence({'error': '403 Forbidden'}) == 'The TLS 1.3 share could not be read this scan (403 Forbidden).'
    assert pqc.share_sentence({'counts': {}, 'since': ''}) == 'No request logged with the TLS fields in the last 7 days — nothing to measure yet.'
    assert pqc.share_sentence({'counts': {'TLS 1.3': 1000}, 'since': '2026-12-27 18:02 UTC'}) == (
        'The 1,000 requests logged since 2026-12-27 18:02 UTC were all TLS 1.3 — no legacy client in the sample; the floor can be raised.')
    assert pqc.share_sentence({'counts': {'TLS 1.3': 1}, 'since': '2026-12-27 18:02 UTC'}).startswith('The 1 request logged since 2026-12-27 18:02 UTC was TLS 1.3 —')
    assert pqc.share_sentence({'counts': {'TLS 1.3': 186, 'TLS 1.2': 50}, 'since': '2026-12-28 06:31 UTC'}) == (
        'The 236 requests logged since 2026-12-28 06:31 UTC: 79% TLS 1.3, 21% TLS 1.2 — legacy clients still appear; raise the floor only when they are gone.')
    assert pqc.share_sentence({'counts': {'TLS 1.3': 996, 'TLS 1.2': 3, 'TLS 1.0': 1}, 'since': 's'}).startswith('The 1,000 requests logged since s: >99% TLS 1.3, <1% TLS 1.2, <1% TLS 1.0 —')
    assert pqc.sample_clean({'counts': {'TLS 1.3': 5}}) and not pqc.sample_clean({'counts': {'TLS 1.3': 5, 'TLS 1.2': 1}}) and not pqc.sample_clean({'counts': {}}) and not pqc.sample_clean(None)
    assert pqc.brief(RuntimeError('<HttpError 429 when requesting x returned "Quota exceeded">\nDetails: ...')) == '<HttpError 429 when requesting x returned "Quota exceeded">'
    assert pqc.brief(RuntimeError('x' * 200)) == 'x' * 157 + '...' and pqc.brief(RuntimeError('')) == 'RuntimeError'
    assert pqc.sampled_line({}) == '' and pqc.sampled_line({'a': {'counts': {}}, 'b': {'error': 'e'}}) == ' The TLS 1.3 share was read for 1 of 2 endpoints below the TLS 1.3 floor that log the TLS fields.'


def test_tls_samples_reads_the_most_exposed_endpoints_up_to_the_cap_paced_and_marks_the_rest(monkeypatch):
    monkeypatch.setattr(pqc, 'SAMPLED_ENDPOINTS', 2)
    monkeypatch.setattr(pqc, 'SAMPLE_PACE', 0.05)
    grouped = by_kind(SAMPLED_EDGE)
    answers = {'fr-bare': {'entries': [entry('TLSv1.3', 0), entry('TLSv1.2', 1)]}, 'fr-old': RuntimeError('<HttpError 429 when requesting entries returned "Quota exceeded">')}
    built = []  # (client, thread) per factory call: v20.4.1 — one client per read, built in the reading thread (httplib2 is not thread-safe)

    def client():
        built.append((Logs(answers), threading.get_ident()))
        return built[-1][0]
    samples = pqc.tls_samples(grouped, client)
    assert samples == {(PROJECT, 'global', 'fr-bare'): {'counts': {'TLS 1.3': 1, 'TLS 1.2': 1}, 'since': '2026-12-27 06:31 UTC'},
                       (PROJECT, 'global', 'fr-old'): {'error': '<HttpError 429 when requesting entries returned "Quota exceeded">'},
                       (PROJECT, 'global', 'fr-modern'): {'skipped': True}}  # beyond the cap: never read
    assert len(built) == 2 and built[0][0] is not built[1][0] and all(ident != threading.get_ident() for _, ident in built)
    started = sorted(t for logs, _ in built for t in logs.started)
    assert len(started) == 2 and started[1] - started[0] >= 0.045  # the two reads started SAMPLE_PACE apart

    def no_client():
        raise AssertionError('no client when there is nothing to read')
    assert pqc.tls_samples(by_kind([]), no_client) == {}

    def broken():
        raise RuntimeError('no Logging client')
    assert pqc.tls_samples(grouped, broken) == {(PROJECT, 'global', 'fr-bare'): {'error': 'no Logging client'}, (PROJECT, 'global', 'fr-old'): {'error': 'no Logging client'},
                                                (PROJECT, 'global', 'fr-modern'): {'skipped': True}}


def test_the_tls12_row_carries_the_measured_share_and_the_positive_line_counts_the_sampled(monkeypatch):
    monkeypatch.setattr(pqc, 'SAMPLED_ENDPOINTS', 2)
    grouped = by_kind(SAMPLED_EDGE)
    samples = {(PROJECT, 'global', 'fr-bare'): {'counts': {'TLS 1.3': 186, 'TLS 1.2': 50}, 'since': '2026-12-28 06:31 UTC'},
               (PROJECT, 'global', 'fr-old'): {'counts': {'TLS 1.3': 20}, 'since': '2026-12-28 06:41 UTC'}, (PROJECT, 'global', 'fr-modern'): {'skipped': True}}
    rows = {r['Resource']: r for r in pqc.key_exchange_rows(grouped, samples)}
    assert rows['fr-bare → px-bare']['Detail'].endswith('gets a classical one. The 236 requests logged since 2026-12-28 06:31 UTC: 79% TLS 1.3, 21% TLS 1.2 — legacy clients still appear; '
                                                        'raise the floor only when they are gone.')
    assert rows['fr-bare → px-bare']['Fix'].endswith('# once the logged TLS 1.3 share says the legacy clients are gone')
    assert rows['fr-old → px-old']['Detail'].endswith('The 20 requests logged since 2026-12-28 06:41 UTC were all TLS 1.3 — no legacy client in the sample; the floor can be raised.')
    assert rows['fr-old → px-old']['Fix'].endswith(f'gcloud compute target-https-proxies update px-old --ssl-policy=tls13-pq --global --project={PROJECT}  # the sampled requests were all TLS 1.3')
    assert rows['fr-modern → px-modern']['Detail'].endswith('Not sampled this scan: the scan samples the 2 most exposed endpoints that log the TLS fields.')
    assert rows['fr-quiet → px-quiet']['Detail'].endswith(pqc.MEASURE)  # no service of its map logs the fields: today's text, and the bes-plain row
    assert rows['bes-plain']['Issue'] == 'TLS fields not logged.' and 'bes-custom' not in rows
    assert {r['_status'] for name, r in rows.items() if name.startswith('fr-') and name != 'fr-deferred → px-deferred'} == {IR}
    assert rows['external edge']['Detail'].endswith('negotiate it by default. The TLS 1.3 share was read for 2 of 3 endpoints below the TLS 1.3 floor that log the TLS fields '
                                                   '(the scan samples the 2 most exposed).')
    unsampled = {r['Resource']: r for r in pqc.key_exchange_rows(grouped)}  # no samples at all (a unit test, a failed client): every row asks for the measurement
    assert all(unsampled[name]['Detail'].endswith(pqc.MEASURE) for name in ('fr-bare → px-bare', 'fr-old → px-old', 'fr-modern → px-modern', 'fr-quiet → px-quiet'))
    assert unsampled['external edge']['Detail'].endswith('negotiate it by default.')


def test_check_post_quantum_reads_the_share_through_the_logging_client(gcp, monkeypatch):
    inventory = Inventory([forwarding('fr-bare', 'targetHttpsProxies', 'px-bare'), https_proxy('px-bare'), url_map('edge-map', 'bes-custom'),
                           backend('bes-custom', optional='CUSTOM', fields=('tls.protocol', 'tls.cipher'))])
    monkeypatch.setattr(pqc.gcp, 'asset_client', lambda credentials=None: inventory)
    gcp.discovery.apis['logging'] = Logs({'fr-bare': {'entries': [entry('TLSv1.3', 0)] * 9 + [entry('TLSv1.2', 2)]}})
    sink = Sink()
    pqc.check_post_quantum('project', PROJECT, JOB, sink=sink)
    finding = sink.by_check()['Post-Quantum Key Exchange']['Finding']
    assert [(r['Resource'], r['Issue']) for r in finding] == [('fr-bare → px-bare', 'TLS 1.2 still accepted at the edge.'), ('external edge', 'Hybrid key exchange already on.')]
    assert finding[0]['Detail'].endswith('The 10 requests logged since 2026-12-26 06:31 UTC: 90% TLS 1.3, 10% TLS 1.2 — legacy clients still appear; raise the floor only when they are gone.')
    assert finding[1]['Detail'].endswith('The TLS 1.3 share was read for 1 of 1 endpoint below the TLS 1.3 floor that log the TLS fields.')
    assert gcp.discovery.calls == [('logging', 'v2')]


def test_classical_encryption_keys_are_the_harvest_case_and_post_quantum_ones_are_not_rows():
    grouped = by_kind([version('wrap', 1, 'RSA_DECRYPT_OAEP_2048_SHA256'), version('agree', 1, 'KEM_ECDH_P256'), version('xwing', 1, 'KEM_XWING'),
                       version('mlkem', 1, 'ML_KEM_768'), version('sign', 1, 'EC_SIGN_P256_SHA256'), version('data', 1, 'GOOGLE_SYMMETRIC_ENCRYPTION'),
                       version('old-wrap', 1, 'RSA_DECRYPT_OAEP_4096_SHA256', 'DESTROYED')])
    rows = pqc.key_exchange_rows(grouped)
    assert rows_by_issue(rows) == [('ring-main/agree', 'Classical encryption key.', IR), ('ring-main/wrap', 'Classical encryption key.', IR)]  # no edge: no positive line
    assert rows[1]['Detail'].startswith('1 enabled version on RSA_DECRYPT_OAEP_2048_SHA256: what is encrypted or wrapped to this key today')
    assert rows[1]['Fix'] == (f'gcloud kms keys create wrap-pq --keyring=ring-main --location=asia-south1 --purpose=key-encapsulation --default-algorithm=kem-xwing '
                              f'--project={PROJECT}  # a hybrid KEM (or ml-kem-768); then re-wrap and retire wrap')


# --- Post-Quantum Signatures ----------------------------------------------------------------------------------------------------------

def test_self_managed_certificates_below_the_floor_are_an_investigation_and_managed_ones_are_not_judged():
    grouped = by_kind([
        https_proxy('px', certificates=('rsa2048', 'p256')), certificate('rsa2048', RSA_2048_PEM), certificate('p256', P256_PEM), certificate('rsa3072', RSA_3072_PEM),
        certificate('p384', P384_PEM), certificate('loose', RSA_2048_PEM), certificate('managed', None, kind='MANAGED'), certificate('r-2048', RSA_2048_PEM, region='asia-south1'),
        cm_certificate('cm-p256', P256_PEM), cm_certificate('cm-p384', P384_PEM), cm_certificate('cm-managed', P256_PEM, managed=True)])
    rows = pqc.signature_rows(grouped)
    assert rows_by_issue(rows) == [('rsa2048', 'Certificate key below the transition floor.', IR), ('p256', 'Certificate key below the transition floor.', IR),
                                   ('loose', 'Certificate key below the transition floor.', IR), ('r-2048', 'Certificate key below the transition floor.', IR),
                                   ('cm-p256', 'Certificate key below the transition floor.', IR)]
    assert rows[0]['Detail'].startswith('RSA-2048 (on px; expires 2027-06-30): CNSA 2.0 names RSA-3072 or P-384') and rows[0]['Detail'].endswith(pqc.PLANNING)
    assert rows[0]['Fix'].startswith('reissue with an RSA-3072 or P-384 key at the next renewal through Certificate Manager (global Compute SSL certificates take RSA-2048 and P-256 only)')
    assert rows[1]['Detail'].startswith('ECDSA P-256 (on px;') and rows[2]['Detail'].startswith('RSA-2048 (not attached to a proxy;')
    assert f'gcloud compute ssl-certificates create r-2048-next --certificate=<cert.pem> --private-key=<key.pem> --region=asia-south1 --project={PROJECT}' in rows[3]['Fix']
    assert rows[4]['Detail'].startswith('ECDSA P-256 (Certificate Manager, global, in no certificate map; expires 2027-03-01)')
    assert rows[4]['Fix'] == f'reissue with an RSA-3072 or P-384 key at the next renewal: gcloud certificate-manager certificates update cm-p256 --certificate-file=<cert.pem> --private-key-file=<key.pem> --location=global --project={PROJECT}'


def test_certificate_manager_certificates_are_placed_by_map_entry_and_proxy_and_a_mapped_proxy_ignores_its_ssl_certificates():
    grouped = by_kind([
        https_proxy('px-map', certificates=('rsa2048',), certificate_map='cmap'), https_proxy('px-plain', certificates=('p256', 'rsa2048')),
        https_proxy('px-r', region='asia-south1', cm_certificates=('cm-regional',)), https_proxy('px-only-map', certificates=('only',), certificate_map='cmap'),
        cm_entry('cmap', 'www', ('cm-p256', 'cm-p384'), 'www.example'), cm_entry('cmap', 'primary', ('cm-primary',)), cm_entry('lonely', 'old', ('cm-orphan',), 'old.example'),
        cm_certificate('cm-p256', P256_PEM), cm_certificate('cm-p384', P384_PEM), cm_certificate('cm-primary', P256_PEM), cm_certificate('cm-orphan', P256_PEM),
        cm_certificate('cm-loose', P256_PEM), cm_certificate('cm-regional', P256_PEM, location='asia-south1'),
        certificate('rsa2048', RSA_2048_PEM), certificate('p256', P256_PEM), certificate('only', RSA_2048_PEM)])
    served, placements = pqc.certificate_placements(grouped)
    assert served == {f'{PROJECT}/global/sslCertificates/p256': ['px-plain'], f'{PROJECT}/global/sslCertificates/rsa2048': ['px-plain'],
                      f'{PROJECT}/locations/asia-south1/certificates/cm-regional': ['px-r']}  # px-map and px-only-map serve a map: their sslCertificates are ignored
    assert placements == {(PROJECT, 'global', 'cm-p256'): [('cmap', 'www.example', ['px-map', 'px-only-map'])], (PROJECT, 'global', 'cm-p384'): [('cmap', 'www.example', ['px-map', 'px-only-map'])],
                          (PROJECT, 'global', 'cm-primary'): [('cmap', 'the primary entry', ['px-map', 'px-only-map'])], (PROJECT, 'global', 'cm-orphan'): [('lonely', 'old.example', [])]}
    details = {r['Resource']: r['Detail'].split('):')[0] + ')' for r in pqc.signature_rows(grouped)}
    assert details == {
        'rsa2048': 'RSA-2048 (on px-plain; expires 2027-06-30)', 'p256': 'ECDSA P-256 (on px-plain; expires 2027-06-30)',
        'only': 'RSA-2048 (listed on px-only-map, which serves certificate map cmap instead; expires 2027-06-30)',
        'cm-p256': 'ECDSA P-256 (Certificate Manager, global, on px-map, px-only-map via map cmap for www.example; expires 2027-03-01)',
        'cm-primary': 'ECDSA P-256 (Certificate Manager, global, on px-map, px-only-map via map cmap for the primary entry; expires 2027-03-01)',
        'cm-orphan': 'ECDSA P-256 (Certificate Manager, global, in map lonely for old.example, which no proxy serves; expires 2027-03-01)',
        'cm-loose': 'ECDSA P-256 (Certificate Manager, global, in no certificate map; expires 2027-03-01)',
        'cm-regional': 'ECDSA P-256 (Certificate Manager, asia-south1, on px-r; expires 2027-03-01)'}  # cm-p384 is at the floor: no row
    assert '--location=asia-south1' in {r['Resource']: r for r in pqc.signature_rows(grouped)}['cm-regional']['Fix']
    assert 'certificatemanager.googleapis.com/CertificateMapEntry' in pqc.PQC_TYPES and 'certificatemanager.googleapis.com/CertificateMap' not in pqc.PQC_TYPES


def test_certificate_authorities_are_judged_by_key_spec_kms_version_or_their_own_certificate():
    grouped = by_kind([
        authority('root-2048', 'RSA_PKCS1_2048_SHA256'), authority('root-384', 'EC_P384_SHA384'), authority('sub-256', 'EC_P256_SHA256', kind='SUBORDINATE'),
        authority('kms-ca', kms_version=f'{RING}/cryptoKeys/ca-key/cryptoKeyVersions/1'), version('ca-key', 1, 'RSA_SIGN_PKCS1_4096_SHA256'),
        authority('kms-unseen', kms_version=f'{RING}/cryptoKeys/other/cryptoKeyVersions/3'),
        authority('old', state='DISABLED', pem_chain=[RSA_2048_PEM]), authority('gone', 'RSA_PKCS1_2048_SHA256', state='DELETED'),
        authority('staged-pq', 'PQ_SIGN_ML_DSA_65', state='STAGED')])
    rows = [r for r in pqc.signature_rows(grouped) if r['Resource'].startswith('pool-main/')]
    assert rows_by_issue(rows) == [('pool-main/root-2048', 'CA key below the transition floor.', IR), ('pool-main/root-384', 'Classical CA key.', INFO),
                                   ('pool-main/sub-256', 'CA key below the transition floor.', IR), ('pool-main/kms-ca', 'Classical CA key.', INFO),
                                   ('pool-main/kms-unseen', 'CA key algorithm not visible.', INFO), ('pool-main/old', 'CA key below the transition floor.', INFO)]
    assert rows[0]['Detail'].startswith('devops root CA root-2048 in pool pool-main, enabled: RSA-2048.')
    assert rows[0]['Fix'].startswith(f'gcloud privateca roots create root-2048-next --pool=pool-main --location=asia-south1 --key-algorithm=ec-p384-sha384')
    assert rows[2]['Fix'].startswith('gcloud privateca subordinates create sub-256-next') and 'subordinate CA sub-256' in rows[2]['Detail']
    assert rows[3]['Detail'].startswith('devops root CA kms-ca in pool pool-main, enabled: RSA-4096, at the transition floor.')
    assert rows[5]['Detail'].startswith('devops root CA old in pool pool-main, disabled: RSA-2048.')  # no keySpec: the CA certificate carries the key


def test_classical_signing_keys_are_informational_and_hmac_sha1_an_investigation():
    grouped = by_kind([version('sign', 1, 'EC_SIGN_P256_SHA256'), version('sign', 2, 'RSA_SIGN_PSS_3072_SHA256'), version('mac', 1, 'HMAC_SHA1'),
                       version('mac256', 1, 'HMAC_SHA256'), version('pq', 1, 'PQ_SIGN_ML_DSA_65'), version('wrap', 1, 'RSA_DECRYPT_OAEP_2048_SHA256'),
                       version('old', 1, 'EC_SIGN_P256_SHA256', 'DESTROYED')])
    rows = pqc.signature_rows(grouped)
    assert rows_by_issue(rows) == [('ring-main/mac', 'HMAC-SHA1 key.', IR), ('ring-main/sign', 'Classical signing key.', INFO)]
    assert rows[0]['Fix'] == f'gcloud kms keys create mac-sha256 --keyring=ring-main --location=asia-south1 --purpose=mac --default-algorithm=hmac-sha256 --project={PROJECT}  # re-key the consumers, destroy the SHA-1 versions of mac'
    assert rows[1]['Detail'].startswith('2 enabled versions on EC_SIGN_P256_SHA256, RSA_SIGN_PSS_3072_SHA256: NIST IR 8547 deprecates classical signatures after 2030.')
    assert '--purpose=asymmetric-signing --default-algorithm=pq-sign-ml-dsa-65' in rows[1]['Fix']


# --- the check ------------------------------------------------------------------------------------------------------------------------

INVENTORY = [forwarding('fr', 'targetHttpsProxies', 'px'), https_proxy('px', 'deferred', certificates=('cert',)), policy('deferred', pq='DEFERRED'),
             url_map('edge-map', 'bes'), backend('bes'), certificate('cert', RSA_2048_PEM), version('sign', 1, 'EC_SIGN_P256_SHA256')]


def test_check_post_quantum_end_to_end(gcp, monkeypatch):
    inventory = Inventory(INVENTORY)
    monkeypatch.setattr(pqc.gcp, 'asset_client', lambda credentials=None: inventory)
    sink = Sink()
    pqc.check_post_quantum('organization', '987654321', JOB, sink=sink)
    records = sink.by_check()
    assert {name: record['Status'] for name, record in records.items()} == {'Post-Quantum Key Exchange': AR, 'Post-Quantum Signatures': IR}
    assert [(r['Resource'], r['Issue']) for r in records['Post-Quantum Key Exchange']['Finding']] == [
        ('fr → px', 'Post-quantum key exchange deferred.'), ('bes', 'TLS fields not logged.'), ('external edge', 'Hybrid key exchange already on.')]
    assert [(r['Resource'], r['Issue']) for r in records['Post-Quantum Signatures']['Finding']] == [('cert', 'Certificate key below the transition floor.'), ('ring-main/sign', 'Classical signing key.')]
    assert inventory.requests == [{'parent': 'organizations/987654321', 'asset_types': pqc.PQC_TYPES, 'content_type': 1}]  # one listing (the fake has no search index)
    assert all('_status' not in r for record in records.values() for r in record['Finding'])
    # Nothing in scope: two all-clear rows. A listing that fails: two Errors.
    monkeypatch.setattr(pqc.gcp, 'asset_client', lambda credentials=None: Inventory())
    sink = Sink()
    pqc.check_post_quantum('folder', '42', JOB, sink=sink)
    assert {name: record['Finding'] for name, record in sink.by_check().items()} == {
        'Post-Quantum Key Exchange': [{'Status': pqc.key_exchange_all_clear(0)}], 'Post-Quantum Signatures': [{'Status': pqc.SIGNATURES_ALL_CLEAR}]}
    monkeypatch.setattr(pqc.gcp, 'asset_client', lambda credentials=None: Inventory(error=RuntimeError('503 inventory unavailable')))
    sink = Sink()
    pqc.check_post_quantum('project', PROJECT, JOB, sink=sink)
    assert {name: (record['Status'], record['Finding']) for name, record in sink.by_check().items()} == {
        'Post-Quantum Key Exchange': ('Error', [{'Error': '503 inventory unavailable'}]), 'Post-Quantum Signatures': ('Error', [{'Error': '503 inventory unavailable'}])}


def test_the_two_names_are_catalogued_scope_level_and_new():
    assert CATEGORY_MAP[pqc.KEY_EXCHANGE_CHECK] == 'Security & Identity' and CATEGORY_MAP[pqc.SIGNATURES_CHECK] == 'Security & Identity'
    assert pqc.KEY_EXCHANGE_CHECK in registry.SCOPE_LEVEL_CHECKS and not any(name in RESHAPED_CHECKS for name in pqc.PQC_CHECKS)
    assert pqc.PQC_TYPES[-1] == 'cloudkms.googleapis.com/CryptoKeyVersion' and 'cloudkms.googleapis.com/CryptoKey' not in pqc.PQC_TYPES  # versions, not templates
