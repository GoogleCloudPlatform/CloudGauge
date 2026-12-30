"""
GKE upgrade readiness and observability (v18.2).

The widest GKE cluster in the case evidence is *upgrades*: node pools upgraded in
business hours because no maintenance window was set, freezes that nobody
declared as an exclusion, upgrades that stall on a PodDisruptionBudget no drain
can satisfy, security bulletins nobody was told about. None of its causes is a
runtime event; every one is a setting readable from Cloud Asset Inventory —
the cluster resource ``gke_security`` already lists, and the Kubernetes
``policy.k8s.io/PodDisruptionBudget`` objects the inventory indexes for every
GKE cluster — so the module reads two listings under the scanned scope and
judges with pure functions:

- **GKE Upgrade Readiness** (Reliability): no maintenance window, active
  maintenance exclusions (the calendar, Informational), upgrade notifications
  off or without security bulletins, node pools that lose capacity during an
  upgrade (``maxUnavailable`` ≥ 1), node pools two minors behind their control
  plane, PodDisruptionBudgets that can never be satisfied (Action Required)
  or allow no disruption right now (Investigation), and (v20.5) the
  multi-replica Deployments and StatefulSets no budget covers — one row per
  cluster naming up to ten of them (Investigation): a node upgrade may evict
  every replica of each at once. Single-replica workloads are not judged (a
  budget on one replica blocks the upgrade instead).
- **GKE Observability** (Operations): system metrics off (Action Required),
  control-plane metrics off, Managed Service for Prometheus off, NodeLocal
  DNSCache off on Standard clusters.
- **GKE Cluster Health** (Reliability, v20.5): a cluster or node pool GKE
  reports as DEGRADED, ERROR or RUNNING_WITH_ERROR (Action Required, with its
  ``statusMessage``) or in a transient state (Informational); every
  ``StatusCondition`` — the service agent deleted, the KMS key unusable, the CA
  expiring are Action Required, the rest (a stockout, a quota, an operator's
  note) Investigation; the control-plane CA expired or expiring within 90 days
  (Action Required) or within a year (Investigation), read from the cluster's
  own certificate; an alpha cluster's deletion date. Same facts, no new call.
- **GKE Backup Coverage** (Reliability, v20.5; rules in ``app.checks.gke_backup``):
  the Backup for GKE agent off, no active plan, a plan without a schedule, a
  last backup that failed or none in a week, an RPO at risk, a short retention
  — from one inventory read of the plans and backups, joined to the clusters.

Autopilot clusters get the cluster-level rows (window, exclusions,
notifications, metrics, budgets, health) and no node-pool readiness rows:
Google manages their pools (a pool's own ERROR state is still reported). System
namespaces' budgets (``kube-*``, ``gke-*``, ``gmp-*``, ``config-management-*``)
are Google's and are not judged. Every finding reaches a verdict or an all-clear
row; a cluster listing that fails is all four checks' Error; a budget or a
backup listing that fails leaves that rule under *Projects not checked* and the
rest of the check standing.
"""
import base64
import logging
from datetime import datetime, timezone

from cryptography import x509
from google.cloud import asset_v1

from app.checks.gke_backup import BACKUP_ALL_CLEAR, BACKUP_COVERAGE_CHECK, BACKUP_TYPES, backup_rows
from app.checks.gke_security import cluster_update, is_autopilot, list_cluster_facts
from app.checks.not_checked import NotChecked
from app.config import SCOPES
from app.services import gcp

UPGRADE_READINESS_CHECK = "GKE Upgrade Readiness"
OBSERVABILITY_CHECK = "GKE Observability"
CLUSTER_HEALTH_CHECK = "GKE Cluster Health"  # v20.5
GKE_OPERATIONS_CHECKS = (UPGRADE_READINESS_CHECK, OBSERVABILITY_CHECK, CLUSTER_HEALTH_CHECK, BACKUP_COVERAGE_CHECK)  # v20.5: health and backup coverage from the same facts
PDB_ASSET = "policy.k8s.io/PodDisruptionBudget"
WORKLOAD_ASSETS = ("apps.k8s.io/Deployment", "apps.k8s.io/StatefulSet")  # v20.5: the workloads a budget should cover
BUDGET_LISTING = [PDB_ASSET, *WORKLOAD_ASSETS]  # one listing under the scope: the budgets and the workloads
MAX_NAMED_WORKLOADS = 10  # a cluster's row names this many uncovered workloads and counts the rest

ACTION_REQUIRED, INVESTIGATION, INFORMATIONAL, COMPLIANT = "Action Required", "Investigation Recommended", "Informational", "Compliant"
STATUS_RANK = {ACTION_REQUIRED: 3, INVESTIGATION: 2, INFORMATIONAL: 1}
# Exclusion scopes that hold back minor or node upgrades (NO_UPGRADES is the default scope and holds back everything).
BLOCKING_EXCLUSION_SCOPES = ("NO_UPGRADES", "NO_MINOR_UPGRADES", "NO_MINOR_OR_NODE_UPGRADES")
# The notification events a filter must admit to be worth having: the upgrades themselves and the security bulletins.
REQUIRED_NOTIFICATION_EVENTS = ("UPGRADE_EVENT", "SECURITY_BULLETIN_EVENT")
NOTIFICATION_FILTER = "UpgradeEvent|UpgradeAvailableEvent|UpgradeInfoEvent|SecurityBulletinEvent"
SYSTEM_METRICS = "SYSTEM_COMPONENTS"
CONTROL_PLANE_METRICS = ("APISERVER", "SCHEDULER", "CONTROLLER_MANAGER")
# Monitoring component names: the API's → gcloud's --monitoring values.
GCLOUD_COMPONENT = {"SYSTEM_COMPONENTS": "SYSTEM", "APISERVER": "API_SERVER"}
SYSTEM_NAMESPACE_PREFIXES = ("kube-", "gke-", "gmp-", "config-management-")
UPGRADE_ALL_CLEAR = ("Every cluster has a maintenance window and upgrade notifications, every node pool upgrades without losing capacity, "
                     "no PodDisruptionBudget blocks a drain, and every multi-replica workload has one.")
OBSERVABILITY_ALL_CLEAR = ("Every cluster sends system and control-plane metrics to Cloud Monitoring and runs Managed Service for Prometheus; "
                           "every Standard cluster runs NodeLocal DNSCache.")
EXAMPLE_WINDOW = "--maintenance-window-start=2026-01-03T18:00:00Z --maintenance-window-end=2026-01-03T22:00:00Z --maintenance-window-recurrence='FREQ=WEEKLY;BYDAY=SA,SU'"
# v20.5: GKE Cluster Health — the cluster's and its pools' state and conditions as GKE reports them, and the control-plane CA's expiry
# read from the cluster's own certificate (``masterAuth.clusterCaCertificate``). Clusters created since 2024 carry 30-year CAs; the
# ones created before carry 5-year CAs, which is what the rule is for.
CA_CRITICAL_DAYS, CA_WARNING_DAYS = 90, 365
BROKEN_STATUSES = ("DEGRADED", "ERROR", "RUNNING_WITH_ERROR")
TRANSIENT_STATUSES = ("PROVISIONING", "RECONCILING", "STOPPING")
BROKEN_CONDITIONS = ("GKE_SERVICE_ACCOUNT_DELETED", "CLOUD_KMS_KEY_ERROR", "CA_EXPIRING")  # the cluster cannot run or will stop: Action Required
CONDITION_FIXES = {
    "GKE_SERVICE_ACCOUNT_DELETED": "restore the Kubernetes Engine service agent: gcloud projects add-iam-policy-binding <project> "
                                   "--member=serviceAccount:service-<project-number>@container-engine-robot.iam.gserviceaccount.com --role=roles/container.serviceAgent",
    "CLOUD_KMS_KEY_ERROR": "re-enable or restore the Cloud KMS key that encrypts the cluster's secrets (gcloud kms keys versions enable …)",
    "CA_EXPIRING": "rotate the credentials: gcloud container clusters update <cluster> --start-credential-rotation, then --complete-credential-rotation",
    "GCE_STOCKOUT": "wait, or move the pool to another zone or machine type (gcloud container node-pools update … --node-locations)",
    "GCE_QUOTA_EXCEEDED": "raise the Compute Engine quota the message names (gcloud compute regions describe <region> shows usage)",
    "SET_BY_OPERATOR": "—",
}
HEALTH_ALL_CLEAR = "Every cluster and node pool under the scope is RUNNING without a condition, and no control-plane CA expires within a year."


# --- facts about a cluster -------------------------------------------------------------------------------------

def parse_time(text):
    """A GKE timestamp (RFC 3339, ``Z`` or an offset, with or without fractions) as an aware datetime; ``None`` when unreadable."""
    if not text:
        return None
    try:
        value = str(text).strip()
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def maintenance_window(cluster):
    """The cluster's maintenance window (daily or recurring), or ``None`` when GKE picks the time."""
    window = (cluster.get("maintenancePolicy") or {}).get("window") or {}
    return window.get("dailyMaintenanceWindow") or window.get("recurringWindow") or None


def active_exclusions(cluster, now):
    """``[(name, scope, end)]`` of the maintenance exclusions still in force at ``now`` whose scope holds back minor or node upgrades."""
    exclusions = ((cluster.get("maintenancePolicy") or {}).get("window") or {}).get("maintenanceExclusions") or {}
    found = []
    for name, exclusion in sorted(exclusions.items()):
        end = parse_time((exclusion or {}).get("endTime"))
        scope = str(((exclusion or {}).get("maintenanceExclusionOptions") or {}).get("scope") or "NO_UPGRADES").upper()
        if end is not None and end > now and scope in BLOCKING_EXCLUSION_SCOPES:
            found.append((name, scope, end))
    return found


def notification_gap(cluster):
    """``"off"`` when upgrade notifications are not published, the missing event types when the filter leaves them out, ``None`` when fine."""
    pubsub = (cluster.get("notificationConfig") or {}).get("pubsub") or {}
    if not pubsub.get("enabled", False):
        return "off"
    events = {str(event).upper() for event in ((pubsub.get("filter") or {}).get("eventType") or [])}
    if not events:  # no filter: every event is published
        return None
    missing = [event for event in REQUIRED_NOTIFICATION_EVENTS if event not in events]
    return missing or None


def surge_issue(pool):
    """``(maxSurge, maxUnavailable)`` when a surge-strategy pool loses capacity during an upgrade (``maxUnavailable`` ≥ 1), else ``None``."""
    settings = pool.get("upgradeSettings") or {}
    if str(settings.get("strategy") or "SURGE").upper() != "SURGE":
        return None
    unavailable = int(settings.get("maxUnavailable") or 0)
    return (int(settings.get("maxSurge") or 0), unavailable) if unavailable >= 1 else None


def version_minor(version):
    """``(1, 32)`` for ``1.32.13-gke.2662000``; ``None`` when the string is not a version."""
    parts = str(version or "").split("-", 1)[0].split(".")
    try:
        return int(parts[0]), int(parts[1])
    except (IndexError, ValueError):
        return None


def minors_behind(pool_version, master_version):
    """How many minors a node pool trails its control plane by (0 when at the same minor or unreadable)."""
    pool, master = version_minor(pool_version), version_minor(master_version)
    if pool is None or master is None or pool[0] != master[0]:
        return 0
    return max(0, master[1] - pool[1])


def upgrade_readiness_rows(fact, now):
    """The *GKE Upgrade Readiness* rows of one cluster (its budgets come from ``pdb_rows``)."""
    cluster, rows = fact["data"], []
    base = {"Project": fact["project_id"], "Cluster": fact["name"], "Location": fact["location"]}

    def row(pool, issue, detail, fix, status):
        rows.append({**base, "Node Pool": pool or "(cluster)", "Issue": issue, "Detail": detail, "Fix": fix, "_status": status})

    if maintenance_window(cluster) is None:
        row(None, "No maintenance window.", "GKE chooses the time: control-plane and node upgrades can land in business hours.",
            cluster_update(fact, EXAMPLE_WINDOW) + "  # an example window: Saturday and Sunday 18:00-22:00 UTC", INVESTIGATION)
    for name, scope, end in active_exclusions(cluster, now):
        row(None, f"Maintenance exclusion {name} in force.", f"{scope.replace('_', ' ').lower()} until {end:%Y-%m-%d}: upgrades resume then.", "", INFORMATIONAL)
    gap = notification_gap(cluster)
    if gap == "off":
        row(None, "Upgrade notifications off.", "Nobody is told of upgrades, new versions or security bulletins.",
            cluster_update(fact, f"--notification-config=pubsub=ENABLED,pubsub-topic=projects/{fact['project_id']}/topics/gke-notifications,filter=\"{NOTIFICATION_FILTER}\"")
            + "  # create the topic first", INVESTIGATION)
    elif gap:
        row(None, f"Upgrade notifications leave out {', '.join(gap)}.", "The filter admits neither the upgrades themselves nor the security bulletins." if len(gap) == 2
            else f"The filter leaves out {gap[0]}.", cluster_update(fact, f"--notification-config=pubsub=ENABLED,filter=\"{NOTIFICATION_FILTER}\""), INVESTIGATION)
    if not is_autopilot(cluster):
        master = cluster.get("currentMasterVersion") or ""
        for pool in cluster.get("nodePools") or []:
            name = pool.get("name")
            surge = surge_issue(pool)
            if surge:
                row(name, "Capacity drops during upgrades.", f"maxSurge {surge[0]}, maxUnavailable {surge[1]}: the pool loses {surge[1]} node(s) while each batch upgrades.",
                    f"gcloud container node-pools update {name} --cluster={fact['name']} --location={fact['location']} --project={fact['project_id']} "
                    f"--max-surge-upgrade=1 --max-unavailable-upgrade=0", INVESTIGATION)
            behind = minors_behind(pool.get("version"), master)
            if behind >= 2:
                auto = bool((pool.get("management") or {}).get("autoUpgrade", False))
                row(name, f"Node pool {behind} minors behind the control plane.",
                    f"{pool.get('version')} against {master}: " + ("GKE will upgrade it in the next window (expect node recreation)." if auto
                                                                  else "auto-upgrade is off, so the control plane cannot take its next minor until the pool moves."),
                    f"gcloud container clusters upgrade {fact['name']} --node-pool={name} --cluster-version={master} --location={fact['location']} --project={fact['project_id']}",
                    INFORMATIONAL if auto else INVESTIGATION)
    return rows


# --- PodDisruptionBudgets ---------------------------------------------------------------------------------------

def pdb_facts(asset):
    """Project, location, cluster, namespace and name from a budget asset's name, with its ``spec`` and ``status``."""
    name = getattr(asset, "name", "") or ""
    parts = name.split("/")

    def after(key):
        return parts[parts.index(key) + 1] if key in parts and parts.index(key) + 1 < len(parts) else ""
    data = getattr(getattr(asset, "resource", None), "data", None) or {}
    return {"project_id": after("projects"), "location": after("locations") or after("zones"), "cluster": after("clusters"),
            "namespace": after("namespaces") or ((data.get("metadata") or {}).get("namespace") or ""),
            "name": parts[-1] if parts else "", "spec": data.get("spec") or {}, "status": data.get("status") or {}}


def is_system_namespace(namespace):
    return str(namespace or "").startswith(SYSTEM_NAMESPACE_PREFIXES)


def _as_int(value):
    """``0``, ``0.0`` (Asset Inventory delivers Kubernetes numbers as Struct floats), ``"2"`` and ``"25%"`` as an int; ``None`` otherwise."""
    try:
        return int(float(str(value).rstrip("%")))
    except (TypeError, ValueError):
        return None


def _number_text(value):
    """``0.0`` → ``"0"``, ``"25%"`` → ``"25%"``: a Kubernetes count or percentage as people write it."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def pdb_budget(spec):
    """``"maxUnavailable: 0"`` / ``"minAvailable: 100%"`` — the budget as written."""
    if "maxUnavailable" in spec:
        return f"maxUnavailable: {_number_text(spec['maxUnavailable'])}"
    if "minAvailable" in spec:
        return f"minAvailable: {_number_text(spec['minAvailable'])}"
    return "(no budget)"


def pdb_assessment(spec, status):
    """``(status, issue)`` for a budget: Action Required when it can never be satisfied, Investigation when it allows no disruption
    right now, ``(None, "")`` otherwise.

    Unsatisfiable: ``maxUnavailable`` 0 (or ``0%``), ``minAvailable`` ``100%``, or an absolute ``minAvailable`` not below the pods the
    budget expects. Exhausted: ``status.disruptionsAllowed`` 0 with pods expected — a snapshot (the inventory lags the cluster).
    """
    expected = _as_int(status.get("expectedPods"))
    if "maxUnavailable" in spec and _as_int(spec["maxUnavailable"]) == 0:
        return ACTION_REQUIRED, "No pod of this workload may ever be evicted: node drains stall (GKE waits up to an hour per node), scale-down never happens."
    if "minAvailable" in spec:
        minimum = _number_text(spec["minAvailable"])
        if minimum.endswith("%") and _as_int(minimum) is not None and _as_int(minimum) >= 100:
            return ACTION_REQUIRED, "No pod of this workload may ever be evicted: node drains stall (GKE waits up to an hour per node), scale-down never happens."
        if not minimum.endswith("%") and expected and _as_int(minimum) is not None and _as_int(minimum) >= expected:
            return ACTION_REQUIRED, f"The budget keeps {minimum} of {expected} pods: none may be evicted until the workload runs more replicas."
    if expected and _as_int(status.get("disruptionsAllowed")) == 0:
        return INVESTIGATION, f"Allows no disruption right now: {_as_int(status.get('currentHealthy')) or 0} of {expected} pods healthy, a drain would block today."
    return None, ""


def pdb_rows(assets):
    """The budget rows of *GKE Upgrade Readiness* — the same seven columns as the cluster rows (one table, one CSV header, one export
    schema): the budget is named in ``Node Pool`` as ``namespace/name``, its spec and status in ``Detail``."""
    rows = []
    for asset in assets:
        fact = pdb_facts(asset)
        if is_system_namespace(fact["namespace"]):
            continue
        status, issue = pdb_assessment(fact["spec"], fact["status"])
        if status is None:
            continue
        allowed = fact["status"].get("disruptionsAllowed")
        healthy, expected = _as_int(fact["status"].get("currentHealthy")), _as_int(fact["status"].get("expectedPods"))
        state = f"{pdb_budget(fact['spec'])} · disruptions allowed {'unknown' if allowed is None else _number_text(allowed)}"
        if healthy is not None and expected is not None:
            state += f" · {healthy} of {expected} pods healthy"
        rows.append({"Project": fact["project_id"], "Cluster": fact["cluster"], "Location": fact["location"], "Node Pool": f"{fact['namespace']}/{fact['name']}",
                     "Issue": "PodDisruptionBudget can never be satisfied." if status == ACTION_REQUIRED else "PodDisruptionBudget allows no disruption right now.",
                     "Detail": f"{state}: {issue}",
                     "Fix": f"kubectl -n {fact['namespace']} edit pdb {fact['name']}  # maxUnavailable: 1, or run more replicas than the budget protects",
                     "_status": status})
    return rows


# --- cluster health (v20.5) ---------------------------------------------------------------------------------------

def ca_expiry(cluster):
    """When the cluster's CA certificate expires (``masterAuth.clusterCaCertificate``: a base64 PEM), or ``None`` when absent or unreadable
    — no certificate, no row: the rule never invents an alarm."""
    text = (cluster.get("masterAuth") or {}).get("clusterCaCertificate")
    if not text:
        return None
    try:
        certificate = x509.load_pem_x509_certificate(base64.b64decode(str(text)))
    except Exception:  # noqa: BLE001 — not a certificate (a synthetic placeholder, a truncated copy)
        return None
    expires = getattr(certificate, "not_valid_after_utc", None)
    return expires if expires is not None else certificate.not_valid_after.replace(tzinfo=timezone.utc)


def condition_code(condition):
    """A ``StatusCondition``'s code: ``code`` when it says something, else its ``canonicalCode`` (the gRPC code), else UNKNOWN."""
    code = str(condition.get("code") or "").upper()
    return code if code and code != "UNKNOWN" else str(condition.get("canonicalCode") or "UNKNOWN").upper()


def cluster_health_rows(fact, now):
    """The *GKE Cluster Health* rows of one cluster: a cluster or node pool GKE reports as DEGRADED, ERROR or RUNNING_WITH_ERROR
    (Action Required, with GKE's ``statusMessage``), one in a transient state (Informational), every ``StatusCondition`` (Action Required
    for the ones that stop the cluster — the service agent deleted, the KMS key unusable, the CA expiring — Investigation for the rest), the
    control-plane CA expired or expiring within 90 days (Action Required) or within a year (Investigation), and an alpha cluster's deletion date."""
    cluster, rows = fact["data"], []
    base = {"Project": fact["project_id"], "Cluster": fact["name"], "Location": fact["location"]}

    def row(component, issue, detail, fix, status):
        rows.append({**base, "Component": component or "(cluster)", "Issue": issue, "Detail": detail, "Fix": fix, "_status": status})

    def state_rows(component, data, kind):
        status = str(data.get("status") or "RUNNING").upper()
        message = str(data.get("statusMessage") or "").strip()
        if status in BROKEN_STATUSES:
            row(component, f"{kind.capitalize()} {status.lower().replace('_', ' ')}.", message or f"GKE reports the {kind} as {status}: it is not fully serving.", "—", ACTION_REQUIRED)
        elif status in TRANSIENT_STATUSES:
            row(component, f"{kind.capitalize()} {status.lower()}.", message or f"An operation is in progress; the {kind} is not fully available until it ends.", "—", INFORMATIONAL)
        for condition in data.get("conditions") or []:
            code = condition_code(condition)
            row(component, f"{kind.capitalize()} condition {code}.", str(condition.get("message") or "").strip() or f"GKE reports {code} on the {kind}.",
                CONDITION_FIXES.get(code, "—"), ACTION_REQUIRED if code in BROKEN_CONDITIONS else INVESTIGATION)

    state_rows(None, cluster, "cluster")
    for pool in cluster.get("nodePools") or []:
        state_rows(pool.get("name"), pool, "node pool")
    expires = ca_expiry(cluster)
    if expires is not None:
        days = (expires - now).days
        if days <= CA_WARNING_DAYS:
            when = f"expired {-days} day(s) ago" if days < 0 else f"expires in {days} day(s)"
            row(None, "Control-plane CA expired." if days < 0 else f"Control-plane CA expires within {'90 days' if days <= CA_CRITICAL_DAYS else 'a year'}.",
                f"The cluster CA is valid until {expires:%Y-%m-%d} ({when}): past that date nodes and clients can no longer authenticate to the control plane. "
                "Credential rotation re-issues the CA; every kubectl and CI client must fetch new credentials before the rotation is completed.",
                f"{cluster_update(fact, '--start-credential-rotation')} && gcloud container clusters get-credentials {fact['name']} --location={fact['location']} "
                f"--project={fact['project_id']}  # on every client, then: {cluster_update(fact, '--complete-credential-rotation')}",
                ACTION_REQUIRED if days <= CA_CRITICAL_DAYS else INVESTIGATION)
    if cluster.get("enableKubernetesAlpha"):
        gone = parse_time(cluster.get("expireTime"))
        row(None, "Alpha cluster.", f"Alpha clusters are deleted automatically{f' — this one on {gone:%Y-%m-%d}' if gone else ' after 30 days'} and cannot be upgraded.", "—", INFORMATIONAL)
    return rows


# --- workloads without a budget (v20.5) -----------------------------------------------------------------------------

def is_pdb_asset(asset):
    return "/policy/poddisruptionbudgets/" in str(getattr(asset, "name", "") or "")


def workload_facts(asset):
    """``{project_id, location, cluster, namespace, kind, name, replicas, labels}`` of a Deployment or StatefulSet asset, ``None`` for anything else."""
    name = str(getattr(asset, "name", "") or "")
    kind = "Deployment" if "/apps/deployments/" in name else "StatefulSet" if "/apps/statefulsets/" in name else None
    if kind is None:
        return None
    parts = name.split("/")

    def after(key):
        return parts[parts.index(key) + 1] if key in parts and parts.index(key) + 1 < len(parts) else ""
    data = getattr(getattr(asset, "resource", None), "data", None) or {}
    spec = data.get("spec") or {}
    template = ((spec.get("template") or {}).get("metadata") or {}).get("labels") or {}
    return {"project_id": after("projects"), "location": after("locations") or after("zones"), "cluster": after("clusters"),
            "namespace": after("namespaces") or ((data.get("metadata") or {}).get("namespace") or ""), "kind": kind, "name": parts[-1] if parts else "",
            "replicas": _as_int(spec.get("replicas")) if spec.get("replicas") is not None else 1, "labels": {str(k): str(v) for k, v in template.items()}}


def selector_matches(selector, labels):
    """Whether a Kubernetes label selector (``matchLabels`` and ``matchExpressions``) selects pods carrying ``labels``; an empty selector selects nothing (a budget must name its pods)."""
    selector = selector or {}
    match_labels, expressions = selector.get("matchLabels") or {}, selector.get("matchExpressions") or []
    if not match_labels and not expressions:
        return False
    if any(labels.get(str(key)) != str(value) for key, value in match_labels.items()):
        return False
    for expression in expressions:
        key, operator, values = str(expression.get("key") or ""), str(expression.get("operator") or "").upper(), {str(v) for v in expression.get("values") or []}
        present = key in labels
        if (operator == "IN" and not (present and labels[key] in values)) or (operator == "NOTIN" and present and labels[key] in values) \
                or (operator == "EXISTS" and not present) or (operator == "DOESNOTEXIST" and present):
            return False
    return True


def uncovered_workloads(assets):
    """``{(project_id, location, cluster): [workload]}`` — the multi-replica Deployments and StatefulSets outside the system namespaces with no
    PodDisruptionBudget in their namespace selecting their pods."""
    budgets, workloads = {}, []
    for asset in assets:
        if is_pdb_asset(asset):
            fact = pdb_facts(asset)
            budgets.setdefault((fact["project_id"], fact["location"], fact["cluster"], fact["namespace"]), []).append(fact["spec"].get("selector") or {})
        else:
            fact = workload_facts(asset)
            if fact is not None:
                workloads.append(fact)
    found = {}
    for workload in workloads:
        if is_system_namespace(workload["namespace"]) or (workload["replicas"] or 0) < 2:
            continue
        selectors = budgets.get((workload["project_id"], workload["location"], workload["cluster"], workload["namespace"]), [])
        if any(selector_matches(selector, workload["labels"]) for selector in selectors):
            continue
        found.setdefault((workload["project_id"], workload["location"], workload["cluster"]), []).append(workload)
    return found


def workload_budget_rows(assets):
    """One *GKE Upgrade Readiness* row per cluster with multi-replica workloads no budget covers (Investigation), naming up to
    ``MAX_NAMED_WORKLOADS`` of them — the same seven columns as the other rows, the workloads in ``Node Pool`` as ``(workloads)``."""
    rows = []
    for (project_id, location, cluster), workloads in sorted(uncovered_workloads(assets).items()):
        workloads.sort(key=lambda w: (w["namespace"], w["name"]))
        named = ", ".join(f"{w['namespace']}/{w['name']} ({w['kind']}, {w['replicas']} replicas)" for w in workloads[:MAX_NAMED_WORKLOADS])
        more = f" and {len(workloads) - MAX_NAMED_WORKLOADS} more" if len(workloads) > MAX_NAMED_WORKLOADS else ""
        first = workloads[0]
        selector = ",".join(f"{k}={v}" for k, v in sorted(first["labels"].items())[:2]) or "app=<label>"
        rows.append({"Project": project_id, "Cluster": cluster, "Location": location, "Node Pool": "(workloads)",
                     "Issue": f"No PodDisruptionBudget on {len(workloads)} multi-replica workload{'s' if len(workloads) != 1 else ''}.",
                     "Detail": f"{named}{more}: a node upgrade or a scale-down may evict every replica of each at once.",
                     "Fix": f"kubectl -n {first['namespace']} create pdb {first['name']}-pdb --selector={selector} --min-available=1  # one budget per workload, with its own selector",
                     "_status": INVESTIGATION})
    return rows


# --- observability -----------------------------------------------------------------------------------------------

def monitoring_components(cluster):
    """The monitoring components a cluster sends (the legacy ``monitoringService`` read as SYSTEM_COMPONENTS when the new config is absent)."""
    config = (cluster.get("monitoringConfig") or {}).get("componentConfig")
    if config is not None:
        return {str(component).upper() for component in (config.get("enableComponents") or [])}
    return set() if str(cluster.get("monitoringService") or "").lower() == "none" else {SYSTEM_METRICS}


def gcloud_monitoring(components):
    """The ``--monitoring=`` value that keeps ``components`` and adds the control-plane metrics."""
    wanted = [SYSTEM_METRICS, *CONTROL_PLANE_METRICS] + sorted(c for c in components if c not in (SYSTEM_METRICS, *CONTROL_PLANE_METRICS))
    return "--monitoring=" + ",".join(GCLOUD_COMPONENT.get(c, c) for c in wanted)


def observability_issues(cluster):
    """``[(signal, state, fix flags, status)]`` of a cluster's metrics and DNS posture."""
    issues, components = [], monitoring_components(cluster)
    if SYSTEM_METRICS not in components:
        issues.append(("System metrics", "off: no node, pod or container metrics reach Cloud Monitoring", gcloud_monitoring(components), ACTION_REQUIRED))
    if not any(metric in components for metric in CONTROL_PLANE_METRICS):
        issues.append(("Control-plane metrics", "off: API server, scheduler and controller-manager metrics (free of charge) are not collected",
                       gcloud_monitoring(components), INVESTIGATION))
    if not is_autopilot(cluster):
        if not ((cluster.get("monitoringConfig") or {}).get("managedPrometheusConfig") or {}).get("enabled", False):
            issues.append(("Managed Service for Prometheus", "off", "--enable-managed-prometheus", INVESTIGATION))
        if not ((cluster.get("addonsConfig") or {}).get("dnsCacheConfig") or {}).get("enabled", False):
            issues.append(("NodeLocal DNSCache", "off: every DNS lookup crosses the node to kube-dns",
                           "--update-addons=NodeLocalDNS=ENABLED  # nodes are recreated in the next maintenance window", INVESTIGATION))
    return issues


def observability_rows(fact):
    return [{"Project": fact["project_id"], "Cluster": fact["name"], "Location": fact["location"], "Signal": signal, "State": state,
             "Fix": cluster_update(fact, flags), "_status": status} for signal, state, flags, status in observability_issues(fact["data"])]


# --- the check ------------------------------------------------------------------------------------------------------

def worst_status(rows):
    """Action Required > Investigation Recommended > Informational, over the rows' ``_status``."""
    return max((row.get("_status", INFORMATIONAL) for row in rows), key=lambda status: STATUS_RANK.get(status, 0), default=COMPLIANT)


def write_rows(sink, job_id, check, rows, all_clear):
    status = worst_status(rows)
    for row in rows:
        row.pop("_status", None)
    result = {"Check": check, "Finding": rows, "Status": status} if rows else {"Check": check, "Finding": [{"Status": all_clear}], "Status": COMPLIANT}
    sink.write_finding(job_id, check.replace(" ", "_"), result)


def fresh_clusters(container, project_id):
    """``{(location, name): cluster}`` from the GKE API itself (``clusters.list``, the call GKE Hygiene makes): the inventory's copy of
    a cluster can lag a maintenance-policy change by hours (the v18.2 probe cluster's exclusion was still absent half an hour later)."""
    response = container.projects().locations().clusters().list(parent=f"projects/{project_id}/locations/-").execute()
    return {(str(cluster.get("location") or ""), cluster.get("name")): cluster for cluster in response.get("clusters") or []}


def refresh_facts(facts, container, skipped):
    """Replaces each fact's inventory copy with the GKE API's, one listing per project; a project whose listing fails keeps the inventory
    copy and is noted under *Projects not checked* (the copy may lag)."""
    by_project = {}
    for fact in facts:
        by_project.setdefault(fact["project_id"], []).append(fact)
    for project_id, project_facts in by_project.items():
        try:
            fresh = fresh_clusters(container, project_id)
        except Exception as e:
            skipped.add(project_id, e, detail="the clusters' current state from the GKE API (the inventory copy was read instead; it can lag a maintenance-policy change)")
            continue
        for fact in project_facts:
            data = fresh.get((fact["location"], fact["name"]))
            if data is not None:
                fact["data"] = data
    return facts


def check_gke_operations(scope, scope_id, job_id, *, sink, now=None):
    """*GKE Upgrade Readiness*, *GKE Observability* (v18.2), *GKE Cluster Health* and *GKE Backup Coverage* (v20.5) from the scope's cluster
    and PodDisruptionBudget listings — health from the same facts with no further call, coverage from one more inventory read (the plans and
    backups) joined to them."""
    print(f"🔧 [{job_id}] Checking GKE upgrade readiness and observability under {scope} {scope_id}...")
    parent = f"{scope}s/{scope_id}"
    try:
        credentials, _ = gcp.auth_default(scopes=SCOPES)
        asset_client = gcp.asset_client(credentials)
        facts = list_cluster_facts(asset_client, parent)
    except Exception as e:
        logging.error(f"[{job_id}] GKE operations: could not list the clusters under {parent}: {e}")
        for check in GKE_OPERATIONS_CHECKS:
            sink.write_finding(job_id, check.replace(" ", "_"), {"Check": check, "Finding": [{"Error": str(e)}], "Status": "Error"})
        return
    now = now or datetime.now(timezone.utc)
    skipped = NotChecked(UPGRADE_READINESS_CHECK)
    if facts:
        refresh_facts(facts, gcp.api_build("container", "v1", credentials=credentials), skipped)
    rows = [row for fact in facts for row in upgrade_readiness_rows(fact, now)]
    if facts:  # no cluster, no budget to read
        try:
            request = {"parent": parent, "asset_types": BUDGET_LISTING, "content_type": asset_v1.ContentType.RESOURCE}
            budget_assets = list(asset_client.list_assets(request=request))
            rows += pdb_rows([asset for asset in budget_assets if is_pdb_asset(asset)]) + workload_budget_rows(budget_assets)  # v20.5: the workloads too
        except Exception as e:
            skipped.add(parent, e, detail="PodDisruptionBudgets and workloads (the drain and budget rules could not be applied)")
    write_rows(sink, job_id, UPGRADE_READINESS_CHECK, rows, UPGRADE_ALL_CLEAR)
    skipped.write(sink, job_id)
    write_rows(sink, job_id, OBSERVABILITY_CHECK, [row for fact in facts for row in observability_rows(fact)], OBSERVABILITY_ALL_CLEAR)
    write_rows(sink, job_id, CLUSTER_HEALTH_CHECK, [row for fact in facts for row in cluster_health_rows(fact, now)], HEALTH_ALL_CLEAR)  # v20.5
    coverage = []  # v20.5: GKE Backup Coverage — one inventory read of the plans and backups under the scope, joined to the same clusters
    if facts:
        try:
            from app.checks.network_edge import list_assets  # here, not at the top: network_edge imports this module's statuses
            coverage = backup_rows(facts, list_assets(asset_client, parent, BACKUP_TYPES), now, parse_time)
        except Exception as e:  # noqa: BLE001 — the plans could not be read: the record says so, the other three stand
            not_read = NotChecked(BACKUP_COVERAGE_CHECK)
            not_read.add(parent, e, detail="the Backup for GKE plans and backups (the inventory read failed)")
            not_read.write(sink, job_id)
    write_rows(sink, job_id, BACKUP_COVERAGE_CHECK, coverage, BACKUP_ALL_CLEAR if facts else "No GKE cluster under the scope.")
