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
"""GKE Backup Coverage (v20.5): whether a cluster has a restore point, from the inventory alone (ADR-067).

Backup for GKE takes scheduled backups of a cluster's Kubernetes resources and volumes. Its plans and backups are Cloud Asset
Inventory resources (``gkebackup.googleapis.com/BackupPlan``, ``…/Backup``), searchable with their content: a plan's ``cluster``,
``backupSchedule``, ``retentionPolicy``, ``rpoRiskLevel`` and ``rpoRiskReason`` (Google's own words), ``state`` and ``deactivated``;
a backup's ``state``, ``createTime``, ``completeTime`` and ``manual``. One read under the scope, joined to the clusters *GKE Upgrade
Readiness* already lists — no Backup for GKE API call, no new role (``roles/cloudasset.viewer`` reads them).

Rows, per cluster and per plan:

- the cluster has **no Backup for GKE agent** (``addonsConfig.gkeBackupAgentConfig``): no plan can target it — Informational, the
  prerequisite (as *TLS fields not logged* is for the TLS 1.3 share);
- the cluster has the agent and **no active plan** — Investigation (a stateless cluster may not need one; the tool cannot know);
- a plan **without a schedule** (no ``cronSchedule``, no ``rpoConfig``): manual backups only — Investigation;
- a scheduled plan whose **last backup failed**, or with **no successful backup in** ``STALE_DAYS`` (and old enough to have had one) —
  Action Required;
- ``rpoRiskLevel`` ≥ 2 — Informational, with the reason verbatim; ``backupRetainDays`` below ``MIN_RETAIN_DAYS`` — Informational;
- a plan for a cluster the scan does not see (deleted, or outside the scope) — Informational.

Each rule reaches a verdict from what the inventory carries; a read that fails leaves the record under *Projects not checked*.
"""
from app.checks.gke_security import cluster_update

BACKUP_COVERAGE_CHECK = "GKE Backup Coverage"
BACKUP_TYPES = ["gkebackup.googleapis.com/BackupPlan", "gkebackup.googleapis.com/Backup"]
ACTION_REQUIRED, INVESTIGATION, INFORMATIONAL = "Action Required", "Investigation Recommended", "Informational"
STALE_DAYS = 7  # a scheduled plan is expected to have succeeded within a week
MIN_RETAIN_DAYS = 7
RPO_AT_RISK = 2  # rpoRiskLevel: 1 = low … 5 = highest; Google sets 2 when the plan has no RPO target
BACKUP_ALL_CLEAR = "Every cluster under the scope has the Backup for GKE agent and an active, scheduled plan whose last backup succeeded."


def tail(path):
    """The last segment of a resource path."""
    return str(path or "").rstrip("/").rsplit("/", 1)[-1]


def backup_facts(asset):
    """``{kind, project_id, location, name, plan, data}`` from a plan or backup asset: ``plan`` is the plan's path
    ``projects/P/locations/L/backupPlans/N`` for both (a backup's name holds its plan)."""
    name = str(getattr(asset, "name", "") or "")
    parts = name.split("/")

    def after(key):
        return parts[parts.index(key) + 1] if key in parts and parts.index(key) + 1 < len(parts) else ""
    data = getattr(getattr(asset, "resource", None), "data", None) or {}
    kind = "backup" if "backups" in parts else "plan"
    plan = f"projects/{after('projects')}/locations/{after('locations')}/backupPlans/{after('backupPlans')}"
    return {"kind": kind, "project_id": after("projects"), "location": after("locations"), "name": parts[-1] if parts else "", "plan": plan, "data": data}


def cluster_key(path):
    """``(project, location, cluster)`` from ``projects/P/locations/L/clusters/C`` (zonal clusters use ``zones``), ``P`` as written — an ID or a number."""
    parts = str(path or "").split("/")

    def after(key):
        return parts[parts.index(key) + 1] if key in parts and parts.index(key) + 1 < len(parts) else ""
    return after("projects"), after("locations") or after("zones"), after("clusters")


def has_agent(cluster):
    return bool(((cluster.get("addonsConfig") or {}).get("gkeBackupAgentConfig") or {}).get("enabled"))


def is_scheduled(plan):
    schedule = plan.get("backupSchedule") or {}
    return bool(schedule.get("cronSchedule") or schedule.get("rpoConfig"))


def newest(backups, key):
    return max(backups, key=lambda b: str(b["data"].get(key) or b["data"].get("createTime") or ""), default=None)


def backup_rows(facts, assets, now, parse_time):
    """The *GKE Backup Coverage* rows: ``facts`` the cluster facts of the scope (``list_cluster_facts``, refreshed), ``assets`` the plan and
    backup assets under it, ``parse_time`` the GKE timestamp parser."""
    rows = []

    def row(project_id, cluster, location, plan, issue, detail, fix, status):
        rows.append({"Project": project_id, "Cluster": cluster, "Location": location, "Plan": plan or "—", "Issue": issue, "Detail": detail, "Fix": fix, "_status": status})

    records = [backup_facts(asset) for asset in assets]
    plans = [r for r in records if r["kind"] == "plan"]
    backups_by_plan = {}
    for record in records:
        if record["kind"] == "backup":
            backups_by_plan.setdefault(record["plan"], []).append(record)
    clusters = {}  # (project id or number, location, name) -> fact
    for fact in facts:
        clusters[(fact["project_id"], fact["location"], fact["name"])] = fact
        if fact.get("project_number"):
            clusters[(fact["project_number"], fact["location"], fact["name"])] = fact
    plans_of = {}  # id(fact) -> active plans
    for plan in plans:
        data = plan["data"]
        fact = clusters.get(cluster_key(data.get("cluster")))
        if fact is None:
            row(plan["project_id"], tail(data.get("cluster")) or "—", plan["location"], plan["name"], "Plan for a cluster the scan does not see.",
                f"Backup plan {plan['name']} targets {data.get('cluster') or 'no cluster'}, which is deleted or outside the scope: its backups protect nothing the scan can name.",
                f"gcloud beta container backup-restore backup-plans delete {plan['name']} --location={plan['location']} --project={plan['project_id']}  # once its backups are no longer needed", INFORMATIONAL)
            continue
        if data.get("deactivated"):
            continue
        plans_of.setdefault(id(fact), []).append(plan)
        where = (fact["project_id"], fact["name"], fact["location"])
        flags = f"--location={plan['location']} --project={plan['project_id']}"
        if not is_scheduled(data):
            row(*where, plan["name"], "Backup plan has no schedule.", "Only manual backups are taken: there is no restore point unless somebody remembers to make one.",
                f"gcloud beta container backup-restore backup-plans update {plan['name']} --cron-schedule='0 3 * * *' {flags}", INVESTIGATION)
        else:
            backups = backups_by_plan.get(plan["plan"], [])
            last = newest(backups, "createTime")
            last_ok = newest([b for b in backups if str(b["data"].get("state") or "").upper() == "SUCCEEDED"], "completeTime")
            created = parse_time(data.get("createTime"))
            ok_at = parse_time((last_ok or {"data": {}})["data"].get("completeTime") or (last_ok or {"data": {}})["data"].get("createTime")) if last_ok else None
            if last is not None and str(last["data"].get("state") or "").upper() == "FAILED":
                row(*where, plan["name"], "Last backup failed.", f"Backup {last['name']} failed: {str(last['data'].get('stateReason') or 'no reason given').strip()} — "
                    f"the newest restore point is {f'from {ok_at:%Y-%m-%d}' if ok_at else 'none'}.",
                    f"gcloud beta container backup-restore backups describe {last['name']} --backup-plan={plan['name']} {flags}", ACTION_REQUIRED)
            elif (ok_at is None or (now - ok_at).days >= STALE_DAYS) and (created is None or (now - created).days >= STALE_DAYS):
                row(*where, plan["name"], f"No successful backup in {STALE_DAYS} days.",
                    f"The plan runs {data['backupSchedule'].get('cronSchedule') or 'on an RPO target'}; the newest successful backup is {f'from {ok_at:%Y-%m-%d}' if ok_at else 'none'}.",
                    f"gcloud beta container backup-restore backups list --backup-plan={plan['name']} {flags}", ACTION_REQUIRED)
        risk = int(data.get("rpoRiskLevel") or 0)
        if risk >= RPO_AT_RISK:
            row(*where, plan["name"], "Recovery point objective at risk.", f"Backup for GKE rates the plan's RPO risk {risk} of 5: {str(data.get('rpoRiskReason') or '').strip() or 'no reason given'}",
                f"gcloud beta container backup-restore backup-plans update {plan['name']} --rpo-target-in-minutes=1440 {flags}", INFORMATIONAL)
        retain = (data.get("retentionPolicy") or {}).get("backupRetainDays")
        if retain is not None and int(retain) < MIN_RETAIN_DAYS:
            row(*where, plan["name"], "Short retention.", f"Backups are kept {int(retain)} day(s): a problem noticed after a week has no restore point before it.",
                f"gcloud beta container backup-restore backup-plans update {plan['name']} --backup-retain-days={MIN_RETAIN_DAYS} {flags}", INFORMATIONAL)
    for fact in facts:
        where = (fact["project_id"], fact["name"], fact["location"])
        if not has_agent(fact["data"]):
            row(*where, None, "Backup for GKE agent off.", "No backup plan can target the cluster until the agent runs; a namespace deletion or a bad upgrade has no restore point.",
                cluster_update(fact, "--update-addons=BackupRestore=ENABLED"), INFORMATIONAL)
        elif not plans_of.get(id(fact)):
            row(*where, None, "No backup plan.", "The agent runs but nothing is scheduled: a namespace deletion or a bad upgrade has no restore point.",
                f"gcloud beta container backup-restore backup-plans create {fact['name']}-daily --cluster=projects/{fact['project_id']}/locations/{fact['location']}/clusters/{fact['name']} "
                f"--all-namespaces --include-secrets --include-volume-data --cron-schedule='0 3 * * *' --backup-retain-days=14 --location={fact['location']} --project={fact['project_id']}",
                INVESTIGATION)
    rows.sort(key=lambda r: (r["Project"], r["Cluster"], r["Plan"] == "—", r["Plan"]))  # a cluster's rows together, its plans before its own line
    return rows
