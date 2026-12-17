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
disabled is inert, and an asymmetric key carries no ``primary`` in the inventory. Nothing here opens a connection, reads a log or scans
source: the records are a reading of settings, kept honest by reading the key material from the certificates' own PEM.
"""
import logging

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
    "certificatemanager.googleapis.com/Certificate", "privateca.googleapis.com/CertificateAuthority", "cloudkms.googleapis.com/CryptoKeyVersion"]

DEFERRED, TLS_1_3 = "DEFERRED", "TLS_1_3"
TLS_FIELDS = ("tls.protocol", "tls.cipher")  # the optional load-balancer log fields that carry the negotiated protocol and cipher
L7_PROTOCOLS = ("HTTP", "HTTPS", "HTTP2", "H2C")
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
    maps = {key(proxy["data"].get("urlMap")) for _, kind, proxy, _ in endpoints if kind == "https"}
    services = set()
    for url_map in grouped.get("urlMaps", []):
        if key(url_map["link"]) in maps:
            services.update(url_map_services(url_map["data"]))
    return services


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

def key_exchange_rows(grouped):
    """The *Post-Quantum Key Exchange* rows; see the module docstring."""
    rows = []

    def row(project_id, resource, issue, detail, fix, status):
        rows.append({"Project": project_id, "Resource": resource, "Issue": issue, "Detail": detail, "Fix": fix, "_status": status})

    endpoints = endpoints_of(grouped)
    ready = 0
    for rule, kind, proxy, policy in endpoints:
        flag = "target-https-proxies" if kind == "https" else "target-ssl-proxies"
        policy_name = tail(proxy["data"].get("sslPolicy")) if proxy["data"].get("sslPolicy") else ""
        where = location_flag(proxy)  # a regional proxy takes a regional policy, a global one a global policy
        mode = str((policy or {}).get("postQuantumKeyExchange") or "DEFAULT").upper()
        minimum = str((policy or {}).get("minTlsVersion") or "TLS_1_0").upper()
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
            row(rule["project_id"], endpoint, "TLS 1.2 still accepted at the edge.",
                f"{accepts}; the hybrid key exchange is TLS 1.3-only, so a client that negotiates 1.2 gets a classical one. "
                "Measure the TLS 1.3 share in the load balancer logs before raising the floor.",
                f"gcloud compute ssl-policies create tls13-pq --profile=RESTRICTED --min-tls-version=1.3 --post-quantum-key-exchange=ENABLED {where} --project={rule['project_id']} && "
                f"gcloud compute {flag} update {proxy['name']} --ssl-policy=tls13-pq {where} --project={rule['project_id']}  "
                "# once the logged TLS 1.3 share says the legacy clients are gone", INVESTIGATION)
        else:
            ready += 1

    served = https_services(grouped, endpoints)
    for service in grouped.get("backendServices", []):
        data = service["data"]
        if not is_external(data) or str(data.get("protocol") or "").upper() not in L7_PROTOCOLS or key(service["link"]) not in served:
            continue
        log = data.get("logConfig") or {}
        mode = str(log.get("optionalMode") or "EXCLUDE_ALL_OPTIONAL").upper()
        fields = {str(field).lower() for field in log.get("optionalFields") or []}
        if log.get("enable") and (mode == "INCLUDE_ALL_OPTIONAL" or (mode == "CUSTOM" and set(TLS_FIELDS) <= fields)):
            continue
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
            "Cloud Run, Cloud Functions, App Engine and every other Google-front-end endpoint negotiate it by default.", "—", INFORMATIONAL)
    return rows


# --- Post-Quantum Signatures ------------------------------------------------------------------------------------------

def certificate_rows(grouped, row):
    """Self-managed certificates below the floor: Compute SSL certificates (with the proxies that serve them) and Certificate Manager's."""
    attached = {}
    for collection in ("targetHttpsProxies", "targetSslProxies"):
        for proxy in grouped.get(collection, []):
            for link in proxy["data"].get("sslCertificates") or []:
                attached.setdefault(key(link), []).append(proxy["name"])
    for certificate in grouped.get("sslCertificates", []):
        data = certificate["data"]
        if data.get("managed") or str(data.get("type") or "SELF_MANAGED").upper() != "SELF_MANAGED":
            continue
        found = certificate_key(data.get("certificate") or (data.get("selfManaged") or {}).get("certificate"))
        if not found or not found[1]:
            continue
        proxies = attached.get(key(certificate["link"]), [])
        regional = certificate["region"] not in ("global", "")
        where = f"on {', '.join(proxies)}" if proxies else "not attached to a proxy"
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
        row(certificate["project_id"], name, "Certificate key below the transition floor.",
            f"{found[0]} (Certificate Manager, {certificate['region'] or 'global'}; expires {str(data.get('expireTime') or '')[:10] or 'unknown'}): CNSA 2.0 names RSA-3072 or P-384 "
            f"for the transition years and ML-DSA after them. {PLANNING}",
            f"reissue with an RSA-3072 or P-384 key at the next renewal: gcloud certificate-manager certificates update {name} --certificate-file=<cert.pem> --private-key-file=<key.pem> "
            f"--location={certificate['region'] or 'global'} --project={certificate['project_id']}", INVESTIGATION)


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
    """Writes *Post-Quantum Key Exchange* and *Post-Quantum Signatures* from one inventory read under the scope."""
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
    write_rows(sink, job_id, KEY_EXCHANGE_CHECK, key_exchange_rows(grouped), key_exchange_all_clear(len(endpoints_of(grouped))))
    write_rows(sink, job_id, SIGNATURES_CHECK, signature_rows(grouped), SIGNATURES_ALL_CLEAR)
