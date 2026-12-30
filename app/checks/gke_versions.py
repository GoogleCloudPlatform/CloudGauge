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
"""GKE Supported Versions (v15): clusters and node pools on versions GKE no longer offers.

``GKE Hygiene`` says whether a cluster is on a release channel and auto-upgrades;
this check says whether what it runs is still supported. The reference is the
server's own view, ``projects.locations.getServerConfig``: the versions it still
offers in that location, as a static list (``validMasterVersions`` /
``validNodeVersions``) and per release channel (``channels[].validVersions``).
A cluster on a channel is judged against its channel's list, a cluster without
one against the static lists. The end-of-support *date* is not in the API (it
is on the release-schedule page), so the check speaks of what is offered:

- **Action Required** - the control plane or a node pool runs a minor that is
  no longer in its list ("1.27 is no longer offered; the oldest supported minor
  is 1.29").
- **Investigation Recommended** - it runs the oldest minor in the list: the
  next to leave support.
- A minor newer than anything in the list (a preview, a list that lags) is not
  flagged: the check never invents an alarm.

One row per component (``Project · Cluster · Location · Component · Version ·
Issue``) with a ``Fix`` per row: the ``gcloud container clusters upgrade``
command to the newest patch of the oldest supported minor (the next minor for
the Investigation rows), which the report shows once per distinct command in
the Fix block under the table. GKE upgrades a control plane one minor at a
time, so a plane more than one minor behind says so in its row. A node pool's
target never exceeds its control plane's version.

The server config is read once per location (it does not vary by project).
A project in which the GKE API is disabled has no clusters and is left out;
any other failure is reported as "Projects not checked". The row identity
used by *Changes since last scan* leaves the ``Version`` column out
(``app.reporting.changes``): a pool is the same finding after a patch, and a
different one once it is on another kind of issue.

v20.5 (ADR-067): the **end-of-support dates** beside each running minor, from a
bundled copy of the official release schedule
(``assets/gke_release_schedule.json``, refreshed by ``tools/gke_schedule.py``
and stamped with the day it was taken). Every flagged row's Issue ends with the
minor's dates, and a cluster whose control plane is not flagged gets one
Informational *Support calendar* row — "standard support ends 2027-01-25,
extended support ends 2027-11-25 (schedule of 2026-12-30)", past tense once a
date has passed. The dates are Google's best-effort predictions (a month, a
quarter or TBD further out) and **never drive a status**: the verdict stays
"offered or not", from the server config. A minor the copy does not know gets
no calendar; ``tests/test_gke_versions.py`` fails the suite when the copy is
older than ``MAX_AGE_DAYS``, so refreshing it is part of cutting a release.
"""
import json
import pathlib
import re
from datetime import date
from functools import lru_cache

from app.checks.not_checked import NotChecked
from app.config import SCOPES
from app.services import gcp

CHECK_NAME = "GKE Supported Versions"
CONTAINER_API = "container.googleapis.com"
CONTROL_PLANE = "Control plane"
# v20.5: the bundled release schedule and how old it may be before the suite refuses it.
SCHEDULE_PATH = pathlib.Path(__file__).resolve().parents[2] / "assets" / "gke_release_schedule.json"
MAX_AGE_DAYS = 120
CALENDAR_ISSUE = "Support calendar:"
STATUS_RANK = {"Action Required": 3, "Investigation Recommended": 2, "Informational": 1}
ALL_CLEAR = "All GKE clusters and node pools run supported versions."
# GKE version strings: "1.29.12-gke.1234567"; the minor is "1.29".
VERSION = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-gke\.(\d+))?")


def minor_of(version):
    """``"1.29"`` of ``"1.29.12-gke.1234567"``, or ``None`` when the version does not parse."""
    match = VERSION.match(str(version or ""))
    return f"{match.group(1)}.{match.group(2)}" if match else None


def version_key(version):
    """Sort key of a GKE version: numeric major, minor, patch and gke build (``None`` for an unparsable one)."""
    match = VERSION.match(str(version or ""))
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def minor_key(minor):
    return version_key(minor)[:2]


def channel_versions(server_config, channel):
    """The ``validVersions`` of ``channel`` in the server config, or ``None`` when it is not a channel the config knows."""
    if channel and channel != "UNSPECIFIED":
        for entry in server_config.get("channels", []):
            if entry.get("channel") == channel:
                return list(entry.get("validVersions", []))
    return None


def supported_versions(server_config, channel, component):
    """The versions GKE still offers to ``component`` (``"master"`` or ``"node"``) of a cluster on ``channel``.

    The channel's ``validVersions`` when the cluster is on a channel the server
    config knows; otherwise the static list for the component.
    """
    versions = channel_versions(server_config, channel)
    if versions is not None:
        return versions
    return list(server_config.get("validMasterVersions" if component == "master" else "validNodeVersions", []))


def newest_patch(minor, versions):
    """The newest offered version of ``minor`` among ``versions``, or ``None``."""
    candidates = [v for v in versions if minor_of(v) == minor and version_key(v)]
    return max(candidates, key=version_key) if candidates else None


def assess(version, versions, where=""):
    """``(status, issue, target version)`` for a component on ``version`` given the ``versions`` offered, or ``None`` when it is fine.

    ``where`` names the list when it is a channel's (``" on the Regular channel"``),
    so the row says why a minor still offered elsewhere counts as gone. ``target
    version`` is where an upgrade should go (``None`` when the list offers nothing
    newer); the caller turns it into the ``gcloud`` command.
    """
    minor = minor_of(version)
    minors = sorted({m for m in (minor_of(v) for v in versions) if m}, key=minor_key)
    if minor is None or not minors:
        return None  # nothing to judge, or nothing to judge against
    oldest = minors[0]
    if minor not in minors:
        if minor_key(minor) > minor_key(minors[-1]):
            return None  # newer than anything offered: not an end-of-support problem
        return "Action Required", f"{minor} is no longer offered{where}; the oldest supported minor is {oldest}.", newest_patch(oldest, versions)
    if minor == oldest:
        target = newest_patch(minors[1], versions) if len(minors) > 1 else None
        return "Investigation Recommended", f"{minor} is the oldest supported minor{where}: the next to leave support.", target
    return None


@lru_cache(maxsize=4)
def load_schedule(path=None):
    """The bundled release schedule — ``{"as_of": "YYYY-MM-DD", "minors": {"1.34": {"end_of_standard_support": …, "end_of_extended_support": …}}}``;
    empty when the asset is missing or unreadable: no calendar, never an alarm."""
    try:
        document = json.loads(pathlib.Path(path or SCHEDULE_PATH).read_text(encoding="utf-8"))
        return {"as_of": str(document.get("as_of") or ""), "minors": dict(document.get("minors") or {})}
    except Exception:  # noqa: BLE001 — a missing or malformed copy
        return {"as_of": "", "minors": {}}


def parse_day(text):
    """``2027-01-25`` as a date; ``None`` for a month, a quarter, TBD or nothing."""
    try:
        return date.fromisoformat(str(text))
    except (TypeError, ValueError):
        return None


def support_calendar(minor, schedule, today):
    """``"standard support ends 2027-01-25, extended support ends 2027-11-25 (schedule of 2026-12-30)"`` for a minor the schedule knows —
    *ended* once a day-level date is behind ``today`` — or ``""`` when it does not: no calendar is invented."""
    entry = (schedule or {}).get("minors", {}).get(minor) or {}
    standard, extended = entry.get("end_of_standard_support"), entry.get("end_of_extended_support")
    if not standard or not extended:
        return ""

    def phrase(label, value):
        day = parse_day(value)
        return f"{label} {'ended' if day and today and day < today else 'ends'} {value}"
    return f"{phrase('standard support', standard)}, {phrase('extended support', extended)} (schedule of {schedule.get('as_of') or 'an unknown date'})"


def upgrade_command(project_id, cluster, location, target, node_pool=None):
    """The ``gcloud`` command that upgrades the control plane (or ``node_pool``) of ``cluster`` to ``target``."""
    what = f"--node-pool={node_pool}" if node_pool else "--master"
    return f"gcloud container clusters upgrade {cluster} --location={location} --project={project_id} {what} --cluster-version={target}"


def more_than_one_minor_apart(version, target):
    """Whether upgrading ``version`` to ``target`` crosses more than one minor (a control plane cannot do that in one step)."""
    (major, minor), (target_major, target_minor) = minor_key(minor_of(version)), minor_key(minor_of(target))
    return target_major > major or target_minor - minor > 1


def cluster_rows(project_id, cluster, server_config, schedule=None, today=None):
    """The finding rows of one cluster: the components on a minor no longer offered or the oldest one, each with its support dates when the
    bundled ``schedule`` knows the minor, and — when the control plane is not flagged and its minor is known — one Informational *Support
    calendar* row (v20.5). Empty when nothing is flagged and the schedule is silent."""
    name, location = cluster.get("name"), cluster.get("location")
    channel = (cluster.get("releaseChannel") or {}).get("channel")
    where = f" on the {channel.capitalize()} channel" if channel_versions(server_config, channel) is not None else ""
    master_version = cluster.get("currentMasterVersion")
    rows = []

    def row(component, version, verdict, node_pool=None):
        status, issue, target = verdict
        calendar = support_calendar(minor_of(version), schedule, today)
        if calendar:
            issue = f"{issue} {calendar[0].upper()}{calendar[1:]}."
        if node_pool and target and version_key(master_version) and version_key(target) > version_key(master_version):
            # A node pool cannot run ahead of its control plane: go as far as the
            # plane allows, or nowhere when the plane is on the same minor.
            if minor_key(minor_of(master_version)) > minor_key(minor_of(version)):
                target = master_version
            else:
                target, issue = None, issue + " Upgrade the control plane first."
        if not node_pool and target and more_than_one_minor_apart(version, target):
            issue += " Control planes upgrade one minor at a time."
        fix = upgrade_command(project_id, name, location, target, node_pool) if target else ""
        rows.append({"Project": project_id, "Cluster": name, "Location": location, "Component": component,
                     "Version": version, "Issue": issue, "Fix": fix, "_status": status})

    verdict = assess(master_version, supported_versions(server_config, channel, "master"), where)
    if verdict:
        row(CONTROL_PLANE, master_version, verdict)
    else:
        calendar = support_calendar(minor_of(master_version), schedule, today)
        if calendar:
            rows.append({"Project": project_id, "Cluster": name, "Location": location, "Component": CONTROL_PLANE, "Version": master_version,
                         "Issue": f"{CALENDAR_ISSUE} {calendar}.", "Fix": "", "_status": "Informational"})
    node_versions = supported_versions(server_config, channel, "node")
    for pool in cluster.get("nodePools", []):
        verdict = assess(pool.get("version"), node_versions, where)
        if verdict:
            row(f"Node pool {pool.get('name')}", pool.get("version"), verdict, node_pool=pool.get("name"))
    return rows


def check_gke_supported_versions(scope_id, all_projects, job_id, *, sink, today=None):
    """Writes the check's record (and the projects it could not check) for every project in ``all_projects``."""
    print(f"🚢 [{job_id}] Checking {CHECK_NAME} in {len(all_projects)} projects...")
    skipped = NotChecked(CHECK_NAME, resource_apis=(CONTAINER_API,))
    schedule, today = load_schedule(), today or date.today()
    credentials, _ = gcp.auth_default(scopes=SCOPES)
    container = gcp.api_build("container", "v1", credentials=credentials)
    configs = {}  # location -> server config: the same in every project

    def server_config(project_id, location):
        if location not in configs:
            configs[location] = container.projects().locations().getServerConfig(name=f"projects/{project_id}/locations/{location}").execute()
        return configs[location]

    rows = []
    for project in all_projects:
        project_id = project["projectId"]
        try:
            clusters = container.projects().locations().clusters().list(parent=f"projects/{project_id}/locations/-").execute().get("clusters", [])
        except Exception as e:
            skipped.add(project_id, e)
            continue
        for cluster in clusters:
            try:
                config = server_config(project_id, cluster.get("location"))
            except Exception as e:
                skipped.add(project_id, e, detail=f"clusters in {cluster.get('location')}")
                continue
            rows.extend(cluster_rows(project_id, cluster, config, schedule, today))

    statuses = {row.pop("_status") for row in rows}
    if rows:
        result = {"Check": CHECK_NAME, "Finding": rows, "Status": max(statuses, key=lambda status: STATUS_RANK.get(status, 0))}
    else:
        # One note, without counts: the notes of a sharded scan merge into one (app.checks.categories).
        result = {"Check": CHECK_NAME, "Finding": [{"Status": ALL_CLEAR}], "Status": "Compliant"}
    sink.write_finding(job_id, CHECK_NAME.replace(" ", "_"), result)
    skipped.write(sink, job_id)
