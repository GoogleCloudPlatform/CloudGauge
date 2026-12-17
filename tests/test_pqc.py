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


def https_proxy(name, policy=None, certificates=(), url_map='edge-map', region=None):
    where = f'regions/{region}' if region else 'global'
    data = {'name': name, 'urlMap': f'{COMPUTE}/{where}/urlMaps/{url_map}', 'sslCertificates': [f'{COMPUTE}/{where}/sslCertificates/{c}' for c in certificates]}
    if policy:
        data['sslPolicy'] = f'{COMPUTE}/{where}/sslPolicies/{policy}'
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


def cm_certificate(name, pem, managed=False):
    full = f'projects/{PROJECT}/locations/global/certificates/{name}'
    data = {'name': full, 'pemCertificate': pem, 'expireTime': '2027-03-01T10:00:00Z'}
    data.update({'managed': {'domains': ['app.example'], 'state': 'ACTIVE'}} if managed else {'selfManaged': {}})
    return asset('certificatemanager', f'locations/global/certificates/{name}', data)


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
    assert rows[4]['Detail'].startswith('ECDSA P-256 (Certificate Manager, global; expires 2027-03-01)')
    assert rows[4]['Fix'] == f'reissue with an RSA-3072 or P-384 key at the next renewal: gcloud certificate-manager certificates update cm-p256 --certificate-file=<cert.pem> --private-key-file=<key.pem> --location=global --project={PROJECT}'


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
