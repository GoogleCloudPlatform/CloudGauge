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
"""v20.5 — GKE Backup Coverage: the rules of ``app.checks.gke_backup`` on plan and backup assets of the shape the inventory returned on
2026-12-30 (a plan with ``cluster``, ``backupSchedule``, ``retentionPolicy``, ``rpoRiskLevel``/``rpoRiskReason``; backups with ``state``,
``createTime``, ``completeTime``, ``manual``, ``clusterMetadata.cluster``)."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.checks import gke_backup as gb
from app.checks.gke_operations import parse_time

NOW = datetime(2026, 12, 30, 9, 0, tzinfo=timezone.utc)
AR, IR, INFO = 'Action Required', 'Investigation Recommended', 'Informational'
PROJECT, NUMBER, LOCATION = 'stark-edge-prod', '385964405060', 'asia-south1'


def stamp(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime('%Y-%m-%dT%H:%M:%S.000000Z')


def cluster(name, agent=True, project_id=PROJECT, location=LOCATION):
    return {'project_id': project_id, 'project_number': NUMBER, 'name': name, 'location': location,
            'data': {'name': name, 'location': location, 'status': 'RUNNING', 'addonsConfig': {'gkeBackupAgentConfig': {'enabled': agent}}}}


def plan(name, for_cluster, cron='0 3 * * *', retain=14, risk=1, reason=None, created_days_ago=30, deactivated=False, project=PROJECT, cluster_project=PROJECT):
    data = {'name': f'projects/{project}/locations/{LOCATION}/backupPlans/{name}', 'cluster': f'projects/{cluster_project}/locations/{LOCATION}/clusters/{for_cluster}',
            'state': 'READY', 'createTime': stamp(created_days_ago), 'retentionPolicy': {'backupRetainDays': retain}, 'rpoRiskLevel': risk,
            'backupConfig': {'allNamespaces': True, 'includeSecrets': True, 'includeVolumeData': True}}
    if cron:
        data['backupSchedule'] = {'cronSchedule': cron, 'nextScheduledBackupTime': stamp(-1)}
    if reason:
        data['rpoRiskReason'] = reason
    if deactivated:
        data['deactivated'] = True
    return SimpleNamespace(name=f'//gkebackup.googleapis.com/projects/{project}/locations/{LOCATION}/backupPlans/{name}', resource=SimpleNamespace(data=data))


def backup(plan_name, name, state, days_ago, reason=None, manual=False, project=PROJECT):
    data = {'name': f'projects/{project}/locations/{LOCATION}/backupPlans/{plan_name}/backups/{name}', 'state': state, 'createTime': stamp(days_ago),
            'completeTime': stamp(days_ago - 0.01), 'manual': manual, 'retainDays': 14, 'sizeBytes': '935003'}
    if reason:
        data['stateReason'] = reason
    return SimpleNamespace(name=f'//gkebackup.googleapis.com/projects/{project}/locations/{LOCATION}/backupPlans/{plan_name}/backups/{name}', resource=SimpleNamespace(data=data))


def rows_of(facts, assets):
    return [(r['Cluster'], r['Plan'], r['Issue'], r['_status']) for r in gb.backup_rows(facts, assets, NOW, parse_time)]


def test_facts_from_the_asset_names():
    fact = gb.backup_facts(backup('cg-plan', 'cg-backup-1', 'SUCCEEDED', 1))
    assert (fact['kind'], fact['project_id'], fact['location'], fact['name'], fact['plan']) == ('backup', PROJECT, LOCATION, 'cg-backup-1', f'projects/{PROJECT}/locations/{LOCATION}/backupPlans/cg-plan')
    assert gb.backup_facts(plan('cg-plan', 'c'))['kind'] == 'plan' and gb.backup_facts(plan('cg-plan', 'c'))['plan'] == fact['plan']
    assert gb.cluster_key(f'projects/{NUMBER}/locations/{LOCATION}/clusters/web') == (NUMBER, LOCATION, 'web')
    assert gb.cluster_key('projects/p/zones/us-central1-a/clusters/zonal') == ('p', 'us-central1-a', 'zonal') and gb.cluster_key(None) == ('', '', '')
    assert gb.has_agent({'addonsConfig': {'gkeBackupAgentConfig': {'enabled': True}}}) and not gb.has_agent({'addonsConfig': {}}) and not gb.has_agent({})
    assert gb.is_scheduled({'backupSchedule': {'cronSchedule': '0 3 * * *'}}) and gb.is_scheduled({'backupSchedule': {'rpoConfig': {'targetRpoMinutes': 60}}}) and not gb.is_scheduled({})


def test_the_cluster_rows_agent_off_and_no_plan():
    assert rows_of([cluster('bare', agent=False)], []) == [('bare', '—', 'Backup for GKE agent off.', INFO)]
    assert rows_of([cluster('naked')], []) == [('naked', '—', 'No backup plan.', IR)]
    assert rows_of([cluster('naked')], [plan('old', 'naked', deactivated=True)]) == [('naked', '—', 'No backup plan.', IR)]  # a deactivated plan is no plan
    row = gb.backup_rows([cluster('naked')], [], NOW, parse_time)[0]
    assert row['Fix'].startswith(f'gcloud beta container backup-restore backup-plans create naked-daily --cluster=projects/{PROJECT}/locations/{LOCATION}/clusters/naked --all-namespaces')
    assert gb.backup_rows([cluster('bare', agent=False)], [], NOW, parse_time)[0]['Fix'] == f'gcloud container clusters update bare --location={LOCATION} --project={PROJECT} --update-addons=BackupRestore=ENABLED'


def test_the_plan_rows_schedule_failures_staleness_rpo_and_retention():
    facts = [cluster('ok'), cluster('failed'), cluster('manual'), cluster('stale'), cluster('short'), cluster('young')]
    assets = [plan('ok-daily', 'ok'), backup('ok-daily', 'b-1', 'SUCCEEDED', 1),
              plan('failed-daily', 'failed'), backup('failed-daily', 'b-1', 'SUCCEEDED', 3), backup('failed-daily', 'b-2', 'FAILED', 1, reason='Volume snapshot failed.'),
              plan('manual-plan', 'manual', cron=None), backup('manual-plan', 'm-1', 'SUCCEEDED', 20, manual=True),
              plan('stale-daily', 'stale'), backup('stale-daily', 'b-1', 'SUCCEEDED', 12),
              plan('short-daily', 'short', retain=3, risk=2, reason='No RPO config is defined. Switch to RPO schedule for better protection.'), backup('short-daily', 'b-1', 'SUCCEEDED', 1),
              plan('young-daily', 'young', created_days_ago=2)]  # created two days ago, no backup yet: not stale
    assert rows_of(facts, assets) == [
        ('failed', 'failed-daily', 'Last backup failed.', AR), ('manual', 'manual-plan', 'Backup plan has no schedule.', IR),
        ('short', 'short-daily', 'Recovery point objective at risk.', INFO), ('short', 'short-daily', 'Short retention.', INFO),
        ('stale', 'stale-daily', 'No successful backup in 7 days.', AR)]
    rows = {(r['Cluster'], r['Issue']): r for r in gb.backup_rows(facts, assets, NOW, parse_time)}
    assert rows[('failed', 'Last backup failed.')]['Detail'] == f'Backup b-2 failed: Volume snapshot failed. — the newest restore point is from {(NOW - timedelta(days=3)):%Y-%m-%d}.'
    assert rows[('stale', 'No successful backup in 7 days.')]['Detail'] == f'The plan runs 0 3 * * *; the newest successful backup is from {(NOW - timedelta(days=12)):%Y-%m-%d}.'
    assert rows[('short', 'Recovery point objective at risk.')]['Detail'] == "Backup for GKE rates the plan's RPO risk 2 of 5: No RPO config is defined. Switch to RPO schedule for better protection."
    assert rows[('short', 'Short retention.')]['Fix'] == f'gcloud beta container backup-restore backup-plans update short-daily --backup-retain-days=7 --location={LOCATION} --project={PROJECT}'
    assert rows[('manual', 'Backup plan has no schedule.')]['Fix'].startswith("gcloud beta container backup-restore backup-plans update manual-plan --cron-schedule='0 3 * * *'")


def test_a_plan_is_matched_by_project_number_and_an_orphan_plan_is_informational():
    assert rows_of([cluster('web')], [plan('web-daily', 'web', cluster_project=NUMBER), backup('web-daily', 'b-1', 'SUCCEEDED', 1)]) == []  # the plan names the project by number
    rows = rows_of([cluster('web')], [plan('web-daily', 'web'), backup('web-daily', 'b-1', 'SUCCEEDED', 1), plan('gone-daily', 'gone')])
    assert rows == [('gone', 'gone-daily', 'Plan for a cluster the scan does not see.', INFO)]
    assert gb.BACKUP_ALL_CLEAR.startswith('Every cluster under the scope has the Backup for GKE agent') and gb.BACKUP_TYPES == ['gkebackup.googleapis.com/BackupPlan', 'gkebackup.googleapis.com/Backup']
