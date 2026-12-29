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
"""Post-quantum readiness (v20.2): a classical key exchange told apart from a classical signature.

*Harvest now, decrypt later* is the reason to look today: traffic or data protected by a classical **key exchange or encryption** key
can be recorded now and read once a cryptographically relevant quantum computer exists. A classical **signature** — a certificate, a
certificate authority, a signing key — cannot be harvested: forging it needs the computer first, so it is a migration-planning item
(NIST IR 8547 deprecates the classical signature algorithms after 2030 and disallows them after 2035; NSA's CNSA 2.0 names RSA-3072
and P-384 as the transition floor and ML-DSA after it). The two records keep the two apart, which sets their statuses: the first can
be Action Required, the second never is.

One Cloud Asset Inventory read under the scope (the search index first, the listing as the fallback — ``list_assets``); no call per
project, no connection to any endpoint, no source scan (ADR-064):

- **Post-Quantum Key Exchange** (Security): an external HTTPS or SSL proxy whose SSL policy sets ``postQuantumKeyExchange=DEFERRED``
  — the explicit opt-out (Action Required; a policy at ``ENABLED``, at ``DEFAULT`` or no policy at all negotiates X25519MLKEM768 with
  TLS 1.3 clients since October 2026); an external edge that still accepts TLS 1.2 — the hybrid key exchange is TLS 1.3-only, so a
  legacy client gets a classical one (Investigation: measure the TLS 1.3 share, then raise the floor); an external HTTPS backend
  service that does not log ``tls.protocol`` and ``tls.cipher``, without which that share cannot be measured (Informational); a Cloud
  KMS key with an enabled version on a classical decryption or key-agreement algorithm — ``RSA_DECRYPT_OAEP_*``, ``KEM_ECDH_*`` — the
  harvest case proper (Investigation); and one Informational line counting the external endpoints already able to negotiate the hybrid
  key exchange.
- **Post-Quantum Signatures** (Security): a self-managed certificate — Compute SSL or Certificate Manager — whose key is below the
  transition floor, RSA under 3072 bits or ECDSA P-256 (Investigation); a Certificate Authority Service CA whose key is below the floor
  (Investigation) or classical at it (Informational); a Cloud KMS signing key with an enabled classical version (Informational); an
  ``HMAC_SHA1`` key (Investigation: deprecated independent of the quantum timeline). Google-managed certificates are Google's keys to
  migrate and are not judged; post-quantum algorithms (``PQ_SIGN_*``, ``ML_KEM_*``, ``KEM_XWING``) produce no row.

A KMS key is judged by its **enabled versions** (``CryptoKeyVersion``), not by its template: a key whose versions are all destroyed or
disabled is inert, and an asymmetric key carries no ``primary`` in the inventory. Nothing here opens a connection or scans source: the
records are a reading of settings, kept honest by reading the key material from the certificates' own PEM.

v20.4 (ADR-066): the one number the TLS 1.2 row asks for is read, not asked for. For an external HTTPS endpoint below the TLS 1.3 floor
whose backend services log the TLS fields, one page of the load balancer's own request log — the newest ``SAMPLE_SIZE`` requests of the
last ``SAMPLE_DAYS`` days, filtered by forwarding rule — is counted by negotiated protocol, and the row's Detail says whether legacy
clients still appear. The read is bounded by construction: one ``entries.list`` call per endpoint, ``SAMPLED_ENDPOINTS`` endpoints per
scan (the most exposed first: no policy or a TLS 1.0 floor, then 1.1, then 1.2), ``SAMPLERS`` in flight and ``SAMPLE_PACE`` apart for
the Logging read quota. A failed read, or an endpoint beyond the cap, says so in its row; the *Hybrid key exchange already on* line
states how many endpoints were sampled. ``roles/logging.viewer`` is the role the tool already holds for Detection. The same release
resolves a Certificate Manager certificate's attachment (:func:`certificate_placements`): the proxy names its certificate map
(``certificateMap``), the map's entries name their certificates (``CertificateMapEntry.certificates``, by project number), so the
Signatures row says *on proxy P via map M for host H*, *in map M, which no proxy serves* or *in no certificate map*; a Compute SSL
certificate listed on a proxy that serves a certificate map is not served either (the API ignores ``sslCertificates`` then) and says so.
"""
import concurrent.futures
import logging
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.checks.gke_operations import ACTION_REQUIRED, INFORMATIONAL, INVESTIGATION, write_rows
from app.checks.network_edge import by_kind, is_external, key, list_assets, tail, url_map_services
from app.config import SCOPES
from app.services import gcp

KEY_EXCHANGE_CHECK = "Post-Quantum Key Exchange"
SIGNATURES_CHECK = "Post-Quantum Signatures"
PQC_CHECKS = (KEY_EXCHANGE_CHECK, SIGNATURES_CHECK)

COMPUTE = "compute.googleapis.com/"
# Regional proxies, URL maps and forwarding rules are indexed under the plain types (the v18.3 lesson); GlobalForwardingRule and
# RegionBackendService are listing-only types (v18.6) — list_assets serves them from the listing.
PQC_TYPES = [COMPUTE + t for t in ("ForwardingRule", "GlobalForwardingRule", "TargetHttpsProxy", "TargetSslProxy", "SslPolicy", "UrlMap",
                                   "BackendService", "RegionBackendService", "SslCertificate")] + [
    "certificatemanager.googleapis.com/Certificate", "certificatemanager.googleapis.com/CertificateMapEntry",  # v20.4: the entries say which map serves a certificate
    "privateca.googleapis.com/CertificateAuthority", "cloudkms.googleapis.com/CryptoKeyVersion"]

DEFERRED, TLS_1_3 = "DEFERRED", "TLS_1_3"
TLS_FIELDS = ("tls.protocol", "tls.cipher")  # the optional load-balancer log fields that carry the negotiated protocol and cipher
L7_PROTOCOLS = ("HTTP", "HTTPS", "HTTP2", "H2C")
# v20.4: the TLS 1.3 share, from one page of the load balancer's request log per endpoint (module docstring, ADR-066).
SAMPLE_SIZE = 1000  # the newest logged requests read per endpoint: one entries.list page, never a second
SAMPLE_DAYS = 7  # how far back that page may reach: a quiet endpoint needs the week to show its legacy clients
SAMPLED_ENDPOINTS = 100  # endpoints sampled per scan, the most exposed first; the rest say so in their row
SAMPLERS = 2  # reads in flight
SAMPLE_PACE = 1.0  # seconds between the starts of two reads: the Logging API allows 60 entries.list calls a minute per project
LB_LOG_TYPES = ("http_load_balancer", "http_external_regional_lb_rule")  # the global and the regional external Application Load Balancer
ENTRY_FIELDS = "entries(timestamp,jsonPayload),nextPageToken"  # a partial response; the API refuses a mask inside jsonPayload
FLOOR_RANK = {"TLS_1_0": 0, "TLS_1_1": 1, "TLS_1_2": 2}  # the lower the floor, the sooner the endpoint is sampled
MEASURE = "Measure the TLS 1.3 share in the load balancer logs before raising the floor."
RSA_FLOOR_BITS = 3072
CURVES_AT_FLOOR = ("secp384r1", "secp521r1")
CURVE_LABELS = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "secp256k1": "secp256k1"}
# Cloud KMS algorithm families, as ``CryptoKeyVersion.algorithm`` spells them.
CLASSICAL_ENCRYPTION = ("RSA_DECRYPT_OAEP_", "KEM_ECDH_")  # decryption and key agreement: the harvest case
CLASSICAL_SIGNING = ("RSA_SIGN_", "EC_SIGN_")  # signatures: planning
POST_QUANTUM = ("PQ_SIGN_", "ML_KEM_", "KEM_XWING")
HMAC_SHA1 = "HMAC_SHA1"
LIVE_VERSION_STATES = ("ENABLED",)
# Certificate Authority Service key specs (``keySpec.algorithm``) and the Cloud KMS signing algorithms a customer-managed CA key can be on:
# ``(label, below the transition floor)``; a post-quantum algorithm is absent and produces no row.
CA_KEYS = {"RSA_PKCS1_2048_SHA256": ("RSA-2048", True), "RSA_PSS_2048_SHA256": ("RSA-2048", True), "EC_P256_SHA256": ("ECDSA P-256", True),
           "RSA_PKCS1_3072_SHA256": ("RSA-3072", False), "RSA_PSS_3072_SHA256": ("RSA-3072", False), "RSA_PKCS1_4096_SHA256": ("RSA-4096", False),
           "RSA_PSS_4096_SHA256": ("RSA-4096", False), "EC_P384_SHA384": ("ECDSA P-384", False),
           "RSA_SIGN_PKCS1_2048_SHA256": ("RSA-2048", True), "RSA_SIGN_PSS_2048_SHA256": ("RSA-2048", True), "EC_SIGN_P256_SHA256": ("ECDSA P-256", True),
           "RSA_SIGN_PKCS1_3072_SHA256": ("RSA-3072", False), "RSA_SIGN_PSS_3072_SHA256": ("RSA-3072", False), "RSA_SIGN_PKCS1_4096_SHA256": ("RSA-4096", False),
           "RSA_SIGN_PSS_4096_SHA256": ("RSA-4096", False), "RSA_SIGN_PKCS1_4096_SHA512": ("RSA-4096", False), "RSA_SIGN_PSS_4096_SHA512": ("RSA-4096", False),
           "EC_SIGN_P384_SHA384": ("ECDSA P-384", False)}
CA_ACTIVE = ("ENABLED", "STAGED", "AWAITING_USER_ACTIVATION")
CA_GONE = ("DELETED", "PENDING_DELETION")

SIGNATURES_ALL_CLEAR = ("Every self-managed certificate, certificate authority and signing key under the scope is at the transition floor "
                        "(RSA-3072, P-384) or post-quantum, and no HMAC-SHA1 key remains.")
PLANNING = "A signature cannot be harvested: plan the change, do not rush it."


def key_exchange_all_clear(endpoints):
    """The all-clear line of *Post-Quantum Key Exchange*, with the count of external endpoints it stands for."""
    edge = (f"All {endpoints} external HTTPS/SSL endpoint{'s' if endpoints != 1 else ''} negotiate the hybrid post-quantum key exchange with TLS 1.3 clients "
            f"and accept nothing below TLS 1.3, every external HTTPS backend service logs the TLS fields" if endpoints else
            "No external HTTPS or SSL endpoint under the scope")
    return f"{edge}, and no Cloud KMS key encrypts with a classical algorithm."


# --- facts ------------------------------------------------------------------------------------------------------------

def certificate_key(pem):
    """``(label, below_floor)`` of the public key of the first certificate in ``pem`` — ``("RSA-2048", True)``, ``("ECDSA P-384", False)``
    — or ``None`` when there is no readable certificate."""
    try:
        public_key = x509.load_pem_x509_certificate(str(pem or "").encode()).public_key()
    except Exception:
        return None
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA-{public_key.key_size}", public_key.key_size < RSA_FLOOR_BITS
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        name = public_key.curve.name
        return f"ECDSA {CURVE_LABELS.get(name, name)}", name not in CURVES_AT_FLOOR
    return type(public_key).__name__.replace("PublicKey", "").replace("_", "") or "unknown", True  # Ed25519 and friends: classical, under the floor


def tls_label(version):
    """``TLS_1_2`` → ``1.2``."""
    return str(version or "TLS_1_0").upper().replace("TLS_", "").replace("_", ".")


def location_flag(fact):
    return "--global" if fact["region"] in ("global", "") else f"--region={fact['region']}"


def endpoints_of(grouped):
    """The external HTTPS and SSL endpoints: ``[(rule, kind, proxy, policy)]`` for every external forwarding rule whose target is a target
    HTTPS or SSL proxy — ``kind`` ``https`` or ``ssl``, ``policy`` the proxy's SSL policy data or ``None`` for none."""
    proxies = {}
    for collection, kind in (("targetHttpsProxies", "https"), ("targetSslProxies", "ssl")):
        for proxy in grouped.get(collection, []):
            proxies[key(proxy["link"])] = (kind, proxy)
    policies = {key(p["link"]): p["data"] for p in grouped.get("sslPolicies", [])}
    found = []
    for rule in grouped.get("forwardingRules", []):
        if not is_external(rule["data"]):
            continue
        kind, proxy = proxies.get(key(rule["data"].get("target")), (None, None))
        if kind is None:
            continue
        policy_link = proxy["data"].get("sslPolicy")
        found.append((rule, kind, proxy, policies.get(key(policy_link)) if policy_link else None))
    return found


def https_services(grouped, endpoints):
    """The backend services the external HTTPS endpoints route to (``key`` form): the URL maps of their proxies, every service they name."""
    maps = services_by_map(grouped)
    services = set()
    for _, kind, proxy, _ in endpoints:
        if kind == "https":
            services.update(maps.get(key(proxy["data"].get("urlMap")), ()))
    return services


def services_by_map(grouped):
    """``{URL map key: {backend service key}}`` — every service each map can route to."""
    return {key(url_map["link"]): set(url_map_services(url_map["data"])) for url_map in grouped.get("urlMaps", [])}


def logs_tls_fields(data):
    """The backend service logs ``tls.protocol`` and ``tls.cipher``: logging on, and every optional field or those two named."""
    log = data.get("logConfig") or {}
    mode = str(log.get("optionalMode") or "EXCLUDE_ALL_OPTIONAL").upper()
    fields = {str(field).lower() for field in log.get("optionalFields") or []}
    return bool(log.get("enable")) and (mode == "INCLUDE_ALL_OPTIONAL" or (mode == "CUSTOM" and set(TLS_FIELDS) <= fields))


def policy_terms(policy):
    """``(post-quantum mode, minimum TLS version)`` of an SSL policy's data, ``None`` read as the defaults (DEFAULT, TLS_1_0)."""
    return str((policy or {}).get("postQuantumKeyExchange") or "DEFAULT").upper(), str((policy or {}).get("minTlsVersion") or "TLS_1_0").upper()


# --- the TLS 1.3 share (v20.4) ----------------------------------------------------------------------------------------

def sample_key(rule):
    return rule["project_id"], rule["region"], rule["name"]


def sample_candidates(grouped):
    """The endpoints whose TLS 1.3 share is worth reading, the most exposed first: external HTTPS endpoints below the TLS 1.3 floor (a
    DEFERRED policy is its own row and needs no measurement) at least one of whose backend services logs the TLS fields — ``[(rule, proxy,
    minimum)]``, ordered by floor (no policy or TLS 1.0, then 1.1, then 1.2), project and name."""
    logged = {key(s["link"]) for s in grouped.get("backendServices", [])
              if is_external(s["data"]) and str(s["data"].get("protocol") or "").upper() in L7_PROTOCOLS and logs_tls_fields(s["data"])}
    maps = services_by_map(grouped)
    found = []
    for rule, kind, proxy, policy in endpoints_of(grouped):
        mode, minimum = policy_terms(policy)
        if kind != "https" or mode == DEFERRED or minimum == TLS_1_3 or not maps.get(key(proxy["data"].get("urlMap")), set()) & logged:
            continue
        found.append((rule, proxy, minimum))
    found.sort(key=lambda candidate: (FLOOR_RANK.get(candidate[2], 2), candidate[0]["project_id"], candidate[0]["name"]))
    return found


def protocol_label(protocol):
    """``TLSv1.2`` → ``TLS 1.2``, ``TLSv1`` → ``TLS 1.0``; anything else as logged."""
    text = str(protocol or "unknown")
    if text.upper().startswith("TLSV"):
        version = text[4:]
        return f"TLS {version if '.' in version else version + '.0'}"
    return text


def percent(n, total):
    """A rounded share that never says 0% for something or 100% for not everything."""
    rounded = round(100.0 * n / total)
    if n and not rounded:
        return "<1%"
    if n != total and rounded == 100:
        return ">99%"
    return f"{rounded}%"


def tls_filter(rule_name, since):
    """The log filter of one endpoint's requests logged with the negotiated protocol, newest first by the caller's ``orderBy``."""
    types = " OR ".join(f'"{t}"' for t in LB_LOG_TYPES)
    return f'resource.type=({types}) AND resource.labels.forwarding_rule_name="{rule_name}" AND jsonPayload.tls.protocol:* AND timestamp>="{since}"'


def read_sample(logging_api, project_id, rule_name, since):
    """``{counts: {protocol label: requests}, since: the oldest request's time}`` over the newest ``SAMPLE_SIZE`` requests of the endpoint
    logged with the TLS fields — one ``entries.list`` page in the forwarding rule's project, where the load balancer writes its log."""
    body = {"resourceNames": [f"projects/{project_id}"], "filter": tls_filter(rule_name, since), "orderBy": "timestamp desc", "pageSize": SAMPLE_SIZE}
    response = logging_api.entries().list(body=body, fields=ENTRY_FIELDS).execute() or {}
    entries = response.get("entries") or []
    counts = Counter(protocol_label(((entry.get("jsonPayload") or {}).get("tls") or {}).get("protocol")) for entry in entries)
    oldest = str(entries[-1].get("timestamp") or "")[:16].replace("T", " ") if entries else ""
    return {"counts": counts, "since": f"{oldest} UTC" if oldest else ""}


class Pace:
    """Starts at least ``seconds`` apart, across threads."""

    def __init__(self, seconds):
        self.seconds, self.next, self.lock = seconds, 0.0, threading.Lock()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            delay = max(0.0, self.next - now)
            self.next = max(now, self.next) + self.seconds
        if delay:
            time.sleep(delay)


def tls_samples(grouped, logging_api_of):
    """``{sample_key: sample}`` for every candidate endpoint: the first ``SAMPLED_ENDPOINTS`` read (``SAMPLERS`` at a time, ``SAMPLE_PACE``
    apart), a failed read carrying ``error``, the ones beyond the cap ``skipped``. ``logging_api_of`` builds a Logging client; it is called
    **in the reading thread, once per read** and never when there is nothing to read — a discovery client rides on an ``httplib2`` transport,
    which is not thread-safe: v20.4.0 shared one client between the two readers, and two overlapping reads failed (``[SSL] internal error``,
    ``'NoneType' object has no attribute 'read'``) or aborted the worker process outright (v20.4.1)."""
    candidates = sample_candidates(grouped)
    samples = {sample_key(rule): {"skipped": True} for rule, _, _ in candidates[SAMPLED_ENDPOINTS:]}
    to_read = candidates[:SAMPLED_ENDPOINTS]
    if not to_read:
        return samples
    since = (datetime.now(timezone.utc) - timedelta(days=SAMPLE_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    pace = Pace(SAMPLE_PACE)

    def read(candidate):
        rule = candidate[0]
        pace.wait()
        try:
            return sample_key(rule), read_sample(logging_api_of(), rule["project_id"], rule["name"], since)
        except Exception as e:  # noqa: BLE001 — one endpoint's failed read (or a client that cannot be built) is one sentence in its row
            logging.warning(f"{KEY_EXCHANGE_CHECK}: could not read the TLS share of {rule['name']} in {rule['project_id']}: {e}")
            return sample_key(rule), {"error": brief(e)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=SAMPLERS) as executor:
        samples.update(dict(executor.map(read, to_read)))
    return samples


def brief(error):
    """The first line of an error, at most 160 characters: an HttpError's full text would swallow the row."""
    text = str(error).strip().splitlines()[0] if str(error).strip() else type(error).__name__
    return text if len(text) <= 160 else text[:157] + "..."


def share_sentence(sample):
    """What the sample says, for the Detail of the *TLS 1.2 still accepted* row: ``None`` when no backend service of the endpoint logs the fields."""
    if sample is None:
        return MEASURE
    if sample.get("skipped"):
        return f"Not sampled this scan: the scan samples the {SAMPLED_ENDPOINTS} most exposed endpoints that log the TLS fields."
    if sample.get("error"):
        return f"The TLS 1.3 share could not be read this scan ({sample['error']})."
    counts = sample["counts"]
    total = sum(counts.values())
    if not total:
        return f"No request logged with the TLS fields in the last {SAMPLE_DAYS} days — nothing to measure yet."
    legacy = total - counts.get("TLS 1.3", 0)
    if not legacy:
        return (f"The {total:,} request{'s' if total != 1 else ''} logged since {sample['since']} {'were all' if total != 1 else 'was'} TLS 1.3 — "
                "no legacy client in the sample; the floor can be raised.")
    parts = ", ".join(f"{percent(n, total)} {label}" for label, n in sorted(counts.items(), key=lambda item: (item[1], item[0]), reverse=True))
    return f"The {total:,} request{'s' if total != 1 else ''} logged since {sample['since']}: {parts} — legacy clients still appear; raise the floor only when they are gone."


def sample_clean(sample):
    return bool(sample) and "counts" in sample and sum(sample["counts"].values()) > 0 and set(sample["counts"]) == {"TLS 1.3"}


def sampled_line(samples):
    """How many endpoints the scan sampled, for the *Hybrid key exchange already on* line; empty when nothing was there to sample."""
    if not samples:
        return ""
    read = sum(1 for sample in samples.values() if "counts" in sample)
    capped = f" (the scan samples the {SAMPLED_ENDPOINTS} most exposed)" if len(samples) > SAMPLED_ENDPOINTS else ""
    return (f" The TLS 1.3 share was read for {read} of {len(samples)} endpoint{'s' if len(samples) != 1 else ''} below the TLS 1.3 floor that log "
            f"the TLS fields{capped}.")


def kms_keys(grouped):
    """``{key path: fact}`` over the **enabled** ``CryptoKeyVersion`` assets: ``{project_id, location, ring, key, algorithms: {algorithm: versions}}``;
    a key whose versions are all destroyed or disabled does not appear."""
    keys = {}
    for version in grouped.get("cryptoKeyVersions", []):
        data = version["data"]
        if str(data.get("state") or "").upper() not in LIVE_VERSION_STATES:
            continue
        parts = str(data.get("name") or key(version["link"])).split("/")
        if "keyRings" not in parts or "cryptoKeys" not in parts:
            continue
        ring, key_name = parts[parts.index("keyRings") + 1], parts[parts.index("cryptoKeys") + 1]
        path = f"{version['project_id']}/{version['region']}/{ring}/{key_name}"
        fact = keys.setdefault(path, {"project_id": version["project_id"], "location": version["region"], "ring": ring, "key": key_name, "algorithms": {}})
        fact["algorithms"].setdefault(str(data.get("algorithm") or "").upper(), []).append(parts[-1])
    return keys


def version_algorithms(grouped):
    """``{key(version name): algorithm}`` over every listed ``CryptoKeyVersion`` (a CA's ``keySpec.cloudKmsKeyVersion`` resolves through it)."""
    return {key(str(v["data"].get("name") or v["link"])): str(v["data"].get("algorithm") or "").upper() for v in grouped.get("cryptoKeyVersions", [])}


def describe_versions(fact, family):
    """``2 enabled versions on RSA_DECRYPT_OAEP_2048_SHA256`` over the algorithms of ``family``."""
    matching = {a: v for a, v in fact["algorithms"].items() if a.startswith(family) or a in family}
    count = sum(len(v) for v in matching.values())
    return f"{count} enabled version{'s' if count != 1 else ''} on {', '.join(sorted(matching))}"


def kms_fix(fact, suffix, purpose, algorithm, note):
    return (f"gcloud kms keys create {fact['key']}-{suffix} --keyring={fact['ring']} --location={fact['location']} --purpose={purpose} "
            f"--default-algorithm={algorithm} --project={fact['project_id']}  # {note}")


# --- Post-Quantum Key Exchange ----------------------------------------------------------------------------------------

def key_exchange_rows(grouped, samples=None):
    """The *Post-Quantum Key Exchange* rows; see the module docstring. ``samples`` is :func:`tls_samples`' reading of the endpoints below the
    floor that log the TLS fields — without it (or for an endpoint that logs nothing) the TLS 1.2 row asks for the measurement."""
    rows = []
    samples = samples or {}

    def row(project_id, resource, issue, detail, fix, status):
        rows.append({"Project": project_id, "Resource": resource, "Issue": issue, "Detail": detail, "Fix": fix, "_status": status})

    endpoints = endpoints_of(grouped)
    ready = 0
    for rule, kind, proxy, policy in endpoints:
        flag = "target-https-proxies" if kind == "https" else "target-ssl-proxies"
        policy_name = tail(proxy["data"].get("sslPolicy")) if proxy["data"].get("sslPolicy") else ""
        where = location_flag(proxy)  # a regional proxy takes a regional policy, a global one a global policy
        mode, minimum = policy_terms(policy)
        endpoint = f"{rule['name']} → {proxy['name']}"
        port = rule["data"].get("portRange") or ",".join(rule["data"].get("ports") or []) or "443"
        if "-" in port and len(set(port.split("-"))) == 1:
            port = port.split("-")[0]  # 443-443 → 443
        if mode == DEFERRED:
            row(rule["project_id"], endpoint, "Post-quantum key exchange deferred.",
                f"SSL policy {policy_name} opts out of X25519MLKEM768 (DEFERRED): every session on port {port} negotiates a classical key exchange — "
                "recordable today, decryptable once a quantum computer exists. Google's load balancers negotiate the hybrid exchange by default since October 2026.",
                f"gcloud compute ssl-policies update {policy_name} --post-quantum-key-exchange=ENABLED {where} --project={rule['project_id']}", ACTION_REQUIRED)
        elif minimum != TLS_1_3:
            accepts = f"SSL policy {policy_name} allows TLS {tls_label(minimum)} and up" if policy is not None else "no SSL policy: the default allows TLS 1.0 and up"
            sample = samples.get(sample_key(rule))
            when = "# the sampled requests were all TLS 1.3" if sample_clean(sample) else "# once the logged TLS 1.3 share says the legacy clients are gone"
            row(rule["project_id"], endpoint, "TLS 1.2 still accepted at the edge.",
                f"{accepts}; the hybrid key exchange is TLS 1.3-only, so a client that negotiates 1.2 gets a classical one. {share_sentence(sample)}",
                f"gcloud compute ssl-policies create tls13-pq --profile=RESTRICTED --min-tls-version=1.3 --post-quantum-key-exchange=ENABLED {where} --project={rule['project_id']} && "
                f"gcloud compute {flag} update {proxy['name']} --ssl-policy=tls13-pq {where} --project={rule['project_id']}  {when}", INVESTIGATION)
        else:
            ready += 1

    served = https_services(grouped, endpoints)
    for service in grouped.get("backendServices", []):
        data = service["data"]
        if not is_external(data) or str(data.get("protocol") or "").upper() not in L7_PROTOCOLS or key(service["link"]) not in served or logs_tls_fields(data):
            continue
        log = data.get("logConfig") or {}
        why = "logging is off" if not log.get("enable") else f"the optional fields {' and '.join(TLS_FIELDS)} are not logged"
        row(service["project_id"], service["name"], "TLS fields not logged.",
            f"backend service {service['name']}: {why} — the share of TLS 1.3 clients, the one number that says whether the floor can be raised, cannot be read from its logs.",
            f"gcloud compute backend-services update {service['name']} --enable-logging{'' if log.get('enable') else ' --logging-sample-rate=1'} "
            f"--logging-optional=CUSTOM --logging-optional-fields={','.join(TLS_FIELDS)} {location_flag(service)} --project={service['project_id']}", INFORMATIONAL)

    for fact in sorted(kms_keys(grouped).values(), key=lambda f: (f["project_id"], f["location"], f["ring"], f["key"])):
        if any(algorithm.startswith(CLASSICAL_ENCRYPTION) for algorithm in fact["algorithms"]):
            row(fact["project_id"], f"{fact['ring']}/{fact['key']}", "Classical encryption key.",
                f"{describe_versions(fact, CLASSICAL_ENCRYPTION)}: what is encrypted or wrapped to this key today can be recorded now and read once a quantum computer exists "
                "(harvest now, decrypt later).",
                kms_fix(fact, "pq", "key-encapsulation", "kem-xwing", f"a hybrid KEM (or ml-kem-768); then re-wrap and retire {fact['key']}"), INVESTIGATION)

    if endpoints and rows:
        row("—", "external edge", "Hybrid key exchange already on.",
            f"{ready} of {len(endpoints)} external HTTPS/SSL endpoint{'s' if len(endpoints) != 1 else ''} negotiate X25519MLKEM768 with TLS 1.3 clients and accept nothing below TLS 1.3; "
            f"Cloud Run, Cloud Functions, App Engine and every other Google-front-end endpoint negotiate it by default.{sampled_line(samples)}", "—", INFORMATIONAL)
    return rows


# --- Post-Quantum Signatures ------------------------------------------------------------------------------------------

def certificate_placements(grouped):
    """v20.4: ``({certificate key: [proxy names]}, {(project_id, location, certificate name): [(map name, host, [proxy names])]})`` — where
    the Compute SSL certificates are served (``sslCertificates`` of the proxies **without** a certificate map, which the API ignores otherwise)
    and where the Certificate Manager certificates are: the map each entry belongs to (its name's path), the proxies that serve that map
    (``certificateMap``), the entry's hostname (the primary entry has none). An entry names its certificates by project number; a map and
    its certificates live in one project, so the entry's own project is the certificate's."""
    served, maps_on = {}, {}
    for collection in ("targetHttpsProxies", "targetSslProxies"):
        for proxy in grouped.get(collection, []):
            if proxy["data"].get("certificateMap"):
                maps_on.setdefault(key(proxy["data"]["certificateMap"]), []).append(proxy["name"])
                continue
            for link in proxy["data"].get("sslCertificates") or []:
                served.setdefault(key(link), []).append(proxy["name"])
    placements = {}
    for entry in grouped.get("certificateMapEntries", []):
        parts = key(entry["link"]).split("/")
        map_key, map_name = "/".join(parts[:-2]), parts[-3] if len(parts) >= 3 else ""
        host = entry["data"].get("hostname") or "the primary entry"
        for path in entry["data"].get("certificates") or []:
            segments = str(path).split("/")
            location = segments[segments.index("locations") + 1] if "locations" in segments else "global"
            placements.setdefault((entry["project_id"], location, segments[-1]), []).append((map_name, host, maps_on.get(map_key, [])))
    return served, placements


def ignored_on(grouped, certificate_key):
    """The proxies that list the Compute SSL certificate but serve a certificate map instead: ``[(proxy name, map name)]``."""
    found = []
    for collection in ("targetHttpsProxies", "targetSslProxies"):
        for proxy in grouped.get(collection, []):
            if proxy["data"].get("certificateMap") and any(key(link) == certificate_key for link in proxy["data"].get("sslCertificates") or []):
                found.append((proxy["name"], tail(proxy["data"]["certificateMap"])))
    return found


def certificate_rows(grouped, row):
    """Self-managed certificates below the floor: Compute SSL certificates (with the proxies that serve them) and Certificate Manager's (with the
    map, host and proxies that serve them — v20.4)."""
    attached, placements = certificate_placements(grouped)
    for certificate in grouped.get("sslCertificates", []):
        data = certificate["data"]
        if data.get("managed") or str(data.get("type") or "SELF_MANAGED").upper() != "SELF_MANAGED":
            continue
        found = certificate_key(data.get("certificate") or (data.get("selfManaged") or {}).get("certificate"))
        if not found or not found[1]:
            continue
        proxies = attached.get(key(certificate["link"]), [])
        regional = certificate["region"] not in ("global", "")
        if proxies:
            where = f"on {', '.join(proxies)}"
        else:
            ignored = ignored_on(grouped, key(certificate["link"]))
            where = (f"listed on {', '.join(sorted({p for p, _ in ignored}))}, which serve{'s' if len(ignored) == 1 else ''} certificate map {', '.join(sorted({m for _, m in ignored}))} instead"
                     if ignored else "not attached to a proxy")
        expires = str(data.get("expireTime") or "")[:10]
        if regional:
            fix = (f"reissue with an RSA-3072 or P-384 key at the next renewal: gcloud compute ssl-certificates create {certificate['name']}-next --certificate=<cert.pem> "
                   f"--private-key=<key.pem> --region={certificate['region']} --project={certificate['project_id']}, then swap it on the proxy")
        else:
            fix = (f"reissue with an RSA-3072 or P-384 key at the next renewal through Certificate Manager (global Compute SSL certificates take RSA-2048 and P-256 only): "
                   f"gcloud certificate-manager certificates create {certificate['name']}-next --certificate-file=<cert.pem> --private-key-file=<key.pem> --project={certificate['project_id']}, "
                   "then a certificate map on the proxy")
        row(certificate["project_id"], certificate["name"], "Certificate key below the transition floor.",
            f"{found[0]} ({where}; expires {expires or 'unknown'}): CNSA 2.0 names RSA-3072 or P-384 for the transition years and ML-DSA after them. {PLANNING}", fix, INVESTIGATION)
    for certificate in grouped.get("certificates", []):
        data = certificate["data"]
        if data.get("managed") or "selfManaged" not in data and not data.get("pemCertificate"):
            continue
        found = certificate_key(data.get("pemCertificate") or (data.get("selfManaged") or {}).get("pemCertificate"))
        if not found or not found[1]:
            continue
        name = tail(certificate["name"])
        location = certificate["region"] or "global"
        direct = attached.get(key(certificate["link"]), [])  # a regional proxy can name a Certificate Manager certificate in sslCertificates
        in_maps = placements.get((certificate["project_id"], location, name), [])
        parts = [f"on {', '.join(proxies)} via map {map_name} for {host}" if proxies else f"in map {map_name} for {host}, which no proxy serves" for map_name, host, proxies in in_maps]
        if direct:
            parts.insert(0, f"on {', '.join(direct)}")
        where = "; ".join(parts) if parts else "in no certificate map"
        row(certificate["project_id"], name, "Certificate key below the transition floor.",
            f"{found[0]} (Certificate Manager, {location}, {where}; expires {str(data.get('expireTime') or '')[:10] or 'unknown'}): CNSA 2.0 names RSA-3072 or P-384 "
            f"for the transition years and ML-DSA after them. {PLANNING}",
            f"reissue with an RSA-3072 or P-384 key at the next renewal: gcloud certificate-manager certificates update {name} --certificate-file=<cert.pem> --private-key-file=<key.pem> "
            f"--location={location} --project={certificate['project_id']}", INVESTIGATION)


def authority_key(data, algorithms):
    """``(label, below_floor)`` of a CA's key: from ``keySpec.algorithm``, else from the Cloud KMS version it names (when the inventory lists
    it), else from the CA certificate itself (``pemCaCertificates``: an older or disabled CA's inventory copy carries no ``keySpec``);
    ``None`` for a post-quantum or unreadable key."""
    spec = data.get("keySpec") or {}
    algorithm = str(spec.get("algorithm") or algorithms.get(key(spec.get("cloudKmsKeyVersion")), "")).upper()
    if algorithm:
        return CA_KEYS.get(algorithm)
    chain = data.get("pemCaCertificates") or []
    return certificate_key(chain[0]) if chain else None


def authority_rows(grouped, row):
    """Certificate Authority Service CAs on classical keys: below the floor (Investigation while the CA is enabled or staged, Informational once
    disabled), at it (Informational); a CA on a customer-managed Cloud KMS key is judged by that version's algorithm when the inventory lists it."""
    algorithms = version_algorithms(grouped)
    for authority in grouped.get("certificateAuthorities", []):
        data = authority["data"]
        state = str(data.get("state") or "ENABLED").upper()
        if state in CA_GONE:
            continue
        found = authority_key(data, algorithms)
        parts = authority["name"].split("/")
        pool = parts[parts.index("caPools") + 1] if "caPools" in parts else ""
        name = tail(authority["name"])
        kind = "subordinate" if str(data.get("type") or "").upper() == "SUBORDINATE" else "root"
        who = f"{str(data.get('tier') or 'enterprise').lower()} {kind} CA {name} in pool {pool}, {state.lower().replace('_', ' ')}"
        spec = data.get("keySpec") or {}
        if found is None:
            if spec.get("cloudKmsKeyVersion"):
                row(authority["project_id"], f"{pool}/{name}", "CA key algorithm not visible.",
                    f"{who}: the key is {spec['cloudKmsKeyVersion']} in Cloud KMS and its version is not in the inventory listing — judge it there.", "—", INFORMATIONAL)
            continue
        label, below = found
        successor = (f"gcloud privateca {'subordinates' if kind == 'subordinate' else 'roots'} create {name}-next --pool={pool} --location={authority['region']} "
                     f"--key-algorithm=ec-p384-sha384 --subject=\"CN=<name>\" --project={authority['project_id']}  # issue from the successor, retire {name} when its certificates have rolled")
        if below:
            row(authority["project_id"], f"{pool}/{name}", "CA key below the transition floor.",
                f"{who}: {label}. CNSA 2.0 names RSA-3072 or P-384 for the transition years; a CA key signs for years, so its successor is the first to plan. {PLANNING}",
                successor, INVESTIGATION if state in CA_ACTIVE else INFORMATIONAL)
        else:
            row(authority["project_id"], f"{pool}/{name}", "Classical CA key.",
                f"{who}: {label}, at the transition floor. NIST IR 8547 deprecates classical signatures after 2030: plan a post-quantum successor (ML-DSA) when Certificate "
                "Authority Service offers it.", "— (no change today; the successor CA when a post-quantum key algorithm is available)", INFORMATIONAL)


def signing_key_rows(grouped, row):
    for fact in sorted(kms_keys(grouped).values(), key=lambda f: (f["project_id"], f["location"], f["ring"], f["key"])):
        algorithms = set(fact["algorithms"])
        if any(algorithm.startswith(CLASSICAL_SIGNING) for algorithm in algorithms):
            row(fact["project_id"], f"{fact['ring']}/{fact['key']}", "Classical signing key.",
                f"{describe_versions(fact, CLASSICAL_SIGNING)}: NIST IR 8547 deprecates classical signatures after 2030. {PLANNING}",
                kms_fix(fact, "pq", "asymmetric-signing", "pq-sign-ml-dsa-65", f"then move the signers and retire {fact['key']}"), INFORMATIONAL)
        if HMAC_SHA1 in algorithms:
            row(fact["project_id"], f"{fact['ring']}/{fact['key']}", "HMAC-SHA1 key.",
                f"{describe_versions(fact, (HMAC_SHA1,))}: SHA-1 is deprecated for new use regardless of the quantum timeline.",
                kms_fix(fact, "sha256", "mac", "hmac-sha256", f"re-key the consumers, destroy the SHA-1 versions of {fact['key']}"), INVESTIGATION)


def signature_rows(grouped):
    """The *Post-Quantum Signatures* rows: certificates, certificate authorities, signing and HMAC-SHA1 keys."""
    rows = []

    def row(project_id, resource, issue, detail, fix, status):
        rows.append({"Project": project_id, "Resource": resource, "Issue": issue, "Detail": detail, "Fix": fix, "_status": status})

    certificate_rows(grouped, row)
    authority_rows(grouped, row)
    signing_key_rows(grouped, row)
    return rows


# --- the check --------------------------------------------------------------------------------------------------------

def check_post_quantum(scope, scope_id, job_id, *, sink):
    """Writes *Post-Quantum Key Exchange* and *Post-Quantum Signatures* from one inventory read under the scope — and, for the endpoints below
    the TLS 1.3 floor that log the TLS fields, one page of the load balancer's request log each (v20.4)."""
    print(f"🔐 [{job_id}] Checking {KEY_EXCHANGE_CHECK} and {SIGNATURES_CHECK} under {scope} {scope_id}...")
    parent = f"{scope}s/{scope_id}"
    try:
        credentials, _ = gcp.auth_default(scopes=SCOPES)
        grouped = by_kind(list_assets(gcp.asset_client(credentials), parent, PQC_TYPES))
    except Exception as e:
        logging.error(f"[{job_id}] {KEY_EXCHANGE_CHECK}: could not list under {parent}: {e}")
        for check in PQC_CHECKS:
            sink.write_finding(job_id, check.replace(" ", "_"), {"Check": check, "Finding": [{"Error": str(e)}], "Status": "Error"})
        return
    samples = tls_samples(grouped, lambda: gcp.api_build("logging", "v2", credentials=credentials))
    write_rows(sink, job_id, KEY_EXCHANGE_CHECK, key_exchange_rows(grouped, samples), key_exchange_all_clear(len(endpoints_of(grouped))))
    write_rows(sink, job_id, SIGNATURES_CHECK, signature_rows(grouped), SIGNATURES_ALL_CLEAR)
