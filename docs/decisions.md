# Architecture decision records

The decisions behind CloudGauge, from the modular application (v5, September 2026) to the
current release — one numbered record per durable choice, with the context it was made in,
what was decided, the alternatives that were weighed and what followed. [RELEASE_NOTES.md](../RELEASE_NOTES.md)
says what shipped in each version; this log says what was chosen and what was given up, so
that a review later can see *why*. Records are never rewritten: a decision that changes gets a
new record and the old one's status says which replaced it. How and when to add one:
[docs/development.md › Recording decisions](development.md#recording-decisions); the suite holds
the log's shape (`tests/test_decisions.py`).

Statuses: **Accepted** (in force), **Superseded by ADR-0NN** (replaced; the newer record says why),
**Deprecated** (no longer in force, nothing replaced it).

## Index

| ADR | Decision | Since | Status |
|---|---|---|---|
| [ADR-001](#adr-001--the-modular-application-built-by-an-app-factory-v5) | The modular application built by an app factory | v5 | Accepted |
| [ADR-002](#adr-002--a-refactor-proven-by-parity-google-cloud-faked-behind-one-seam-the-suite-runs-inside-the-image-v5) | A refactor proven by parity; Google Cloud faked behind one seam; the suite runs inside the image | v5 | Accepted |
| [ADR-003](#adr-003--gemini-through-the-gen-ai-sdk-with-automatic-model-selection-v5) | Gemini through the Gen AI SDK with automatic model selection | v5 | Accepted |
| [ADR-004](#adr-004--a-canary-revision-runs-its-own-scans-the-token-audience-is-not-the-task-url-v5) | A canary revision runs its own scans: the token audience is not the task URL | v5 | Accepted |
| [ADR-005](#adr-005--sharded-scans-cloud-tasks-fan-out-twenty-project-shards-and-one-scope-shard-v7) | Sharded scans: Cloud Tasks fan-out, twenty-project shards and one scope shard | v7 | Accepted |
| [ADR-006](#adr-006--fan-in-without-a-database-markers-a-deterministic-task-name-a-sweeper-v7) | Fan-in without a database: markers, a deterministic task name, a sweeper | v7 | Accepted |
| [ADR-007](#adr-007--a-synthetic-organization-is-the-sizing-instrument-and-the-offline-rehearsal-v7) | A synthetic organization is the sizing instrument and the offline rehearsal | v7 | Accepted |
| [ADR-008](#adr-008--a-report-built-for-large-organizations-one-page-per-category-bounded-rows-one-self-contained-file-v8) | A report built for large organizations: one page per category, bounded rows, one self-contained file | v8 | Accepted |
| [ADR-009](#adr-009--speak-of-projects-not-shards-v9) | Speak of projects, not shards | v9 | Accepted |
| [ADR-010](#adr-010--the-job-time-limit-is-sized-from-the-scan-v10) | The job time limit is sized from the scan | v10 | Accepted |
| [ADR-011](#adr-011--every-category-has-a-page-and-no-page-is-blank-v12) | Every category has a page, and no page is blank | v12 | Accepted |
| [ADR-012](#adr-012--projects-not-checked-instead-of-silent-passes-what-cannot-be-read-is-an-error-never-a-finding-v13) | “Projects not checked” instead of silent passes; what cannot be read is an Error, never a finding | v13 | Accepted |
| [ADR-013](#adr-013--briefings-informational-outside-the-score-one-row-per-event-v14) | Briefings: Informational, outside the score, one row per event | v14 | Accepted |
| [ADR-014](#adr-014--one-remediation-convention-an-exact-fix-from-the-check-gemini-for-the-gaps-v141) | One remediation convention: an exact Fix from the check, Gemini for the gaps | v14.1 | Accepted |
| [ADR-015](#adr-015--a-presentation-layer-over-raw-rows-nothing-shortened-at-the-source-v141) | A presentation layer over raw rows; nothing shortened at the source | v14.1 | Accepted |
| [ADR-016](#adr-016--one-design-system-inlined-into-every-page-v142) | One design system, inlined into every page | v14.2 | Accepted |
| [ADR-017](#adr-017--a-summary-per-scan-in-the-results-bucket-the-next-scan-compares-itself-with-it-v15) | A summary per scan in the results bucket; the next scan compares itself with it | v15 | Accepted |
| [ADR-018](#adr-018--comparison-rules-written-so-the-numbers-never-flatter-or-alarm-v15) | Comparison rules written so the numbers never flatter or alarm | v15 | Accepted |
| [ADR-019](#adr-019--the-scorecard-is-a-one-pager-that-recomputes-nothing-v151) | The Scorecard is a one-pager that recomputes nothing | v15.1 | Accepted |
| [ADR-020](#adr-020--deterministic-output-the-csv-lists-tables-in-the-pages-order-v151) | Deterministic output: the CSV lists tables in the page's order | v15.1 | Accepted |
| [ADR-021](#adr-021--scores-count-verdicts-an-error-is-coverage-organization-policies-is-one-check-not-assessed-instead-of-100-v152) | Scores count verdicts: an Error is coverage, Organization Policies is one check, Not assessed instead of 100% | v15.2 | Accepted |
| [ADR-022](#adr-022--folder-and-project-scans-scope-level-checks-run-without-projects-policies-resolve-nearest-wins-membership-is-reconciled-v153) | Folder and project scans: scope-level checks run without projects, policies resolve nearest-wins, membership is reconciled | v15.3 | Accepted |
| [ADR-023](#adr-023--authenticated-by-default-two-cloud-run-services-from-one-image-iap-in-front-of-the-pages-the-worker-internal-v16) | Authenticated by default: two Cloud Run services from one image, IAP in front of the pages, the worker internal | v16 | Accepted |
| [ADR-024](#adr-024--identity-from-the-verified-iap-assertion-never-from-a-plain-header-v16) | Identity from the verified IAP assertion, never from a plain header | v16 | Accepted |
| [ADR-025](#adr-025--nothing-in-the-bucket-is-addressed-by-a-browser-downloads-go-through-the-service-behind-the-sign-in-v161) | Nothing in the bucket is addressed by a browser: downloads go through the service, behind the sign-in | v16.1 | Accepted |
| [ADR-026](#adr-026--a-record-of-scans-the-bigquery-export-is-append-only-loaded-for-free-and-can-never-fail-a-scan-v17) | A record of scans: the BigQuery export is append-only, loaded for free, and can never fail a scan | v17 | Accepted |
| [ADR-027](#adr-027--scheduled-scans-post-to-the-worker-as-the-service-account-and-a-scope-scans-once-at-a-time-v17) | Scheduled scans post to the worker as the service account, and a scope scans once at a time | v17 | Accepted |
| [ADR-028](#adr-028--the-history-page-reads-stored-summaries-rescored-under-the-current-rule-as-a-document-with-no-script-v17) | The history page reads stored summaries, rescored under the current rule, as a document with no script | v17 | Accepted |
| [ADR-029](#adr-029--read-only-roles-only-nothing-on-any-billing-account-and-no-new-organization-level-role-per-release-v17) | Read-only roles only, nothing on any billing account, and no new organization-level role per release | v17 | Accepted |
| [ADR-030](#adr-030--sharded-and-inline-scans-write-the-same-records-v17) | Sharded and inline scans write the same records | v17 | Accepted |
| [ADR-031](#adr-031--a-check-is-a-pure-rule-over-the-apis-own-json-tested-on-fixtures-of-real-shapes-with-a-verdict-vocabulary-v171) | A check is a pure rule over the API's own JSON, tested on fixtures of real shapes, with a verdict vocabulary | v17.1 | Accepted |
| [ADR-032](#adr-032--iam-reads-are-permission-based-google-managed-agents-and-self-bindings-are-never-findings-verdicts-by-kind-of-holder-v171) | IAM reads are permission-based; Google-managed agents and self-bindings are never findings; verdicts by kind of holder | v17.1 | Accepted |
| [ADR-033](#adr-033--a-release-prompted-by-an-incident-describes-the-pattern-never-the-case-cloudgauge-never-connects-to-a-cluster-v171) | A release prompted by an incident describes the pattern, never the case; CloudGauge never connects to a cluster | v17.1 | Accepted |
| [ADR-034](#adr-034--terraform-is-a-second-deployment-method-tied-to-the-first-by-tests-that-builds-no-image-v172) | Terraform is a second deployment method, tied to the first by tests, that builds no image | v17.2 | Accepted |
| [ADR-035](#adr-035--googles-incidents-are-not-the-customers-posture-incidents-count-as-evidence-on-the-customers-own-assets-v173) | Google's incidents are not the customer's posture; incidents count as evidence on the customer's own assets | v17.3 | Accepted |
| [ADR-036](#adr-036--inherited-checks-are-revalidated-against-todays-apis-a-rule-must-be-failable-and-ask-what-the-cited-practice-asks-what-cannot-reach-a-verdict-is-retired-v18) | Inherited checks are revalidated against today's APIs; a rule must be failable and ask what the cited practice asks; what cannot reach a verdict is retired | v18 | Accepted |
| [ADR-037](#adr-037--where-checks-come-from-published-guidance-and-the-aggregate-pattern-of-support-scored-on-one-rubric-one-theme-per-release-v182) | Where checks come from: published guidance and the aggregate pattern of support, scored on one rubric, one theme per release | v18.2 | Accepted |
| [ADR-038](#adr-038--read-from-cloud-asset-inventory-at-the-broadest-granularity-re-read-fresh-where-the-inventory-lags-retry-a-refused-search-type-by-type-v182) | Read from Cloud Asset Inventory at the broadest granularity; re-read fresh where the inventory lags; retry a refused search type by type | v18.2 | Accepted |
| [ADR-039](#adr-039--record-conventions-fixed-columns-per-check-status-from-the-worst-row-google-managed-objects-never-rows-v182) | Record conventions: fixed columns per check, status from the worst row, Google-managed objects never rows | v18.2 | Accepted |
| [ADR-040](#adr-040--reference-tables-ship-in-the-image-can-be-replaced-by-url-and-amended-by-overrides-and-the-report-prints-their-provenance-v181) | Reference tables ship in the image, can be replaced by URL and amended by overrides, and the report prints their provenance | v18.1 | Accepted |
| [ADR-041](#adr-041--configuration-by-environment-variables-validated-at-startup-carried-by-both-deployment-paths-the-queue-is-created-but-never-modified-v185) | Configuration by environment variables, validated at startup, carried by both deployment paths; the queue is created but never modified | v18.5 | Accepted |
| [ADR-042](#adr-042--request-hardening-identifiers-validated-at-every-entry-same-origin-for-state-changing-posts-bounded-bodies-and-the-worker-verifies-its-caller-v1861) | Request hardening: identifiers validated at every entry, same-origin for state-changing POSTs, bounded bodies, and the worker verifies its caller | v18.6.1 | Accepted |
| [ADR-043](#adr-043--workload-identity-conventions-a-default-service-account-with-privilege-is-action-required-a-dedicated-account-is-never-a-row-v185) | Workload identity conventions: a default service account with privilege is Action Required; a dedicated account is never a row | v18.5 | Accepted |
| [ADR-044](#adr-044--spend-is-read-from-the-billing-export-in-bigquery-with-dataset-level-access-and-parameterised-partition-pruned-queries-v188) | Spend is read from the billing export in BigQuery, with dataset-level access and parameterised, partition-pruned queries | v18.8 | Accepted |
| [ADR-045](#adr-045--api-attribution-by-a-static-client-identifier-with-a-one-variable-opt-out-no-phone-home-a-guardrail-keeps-the-public-repository-clean-v1881) | API attribution by a static client identifier with a one-variable opt-out; no phone-home; a guardrail keeps the public repository clean | v18.8.1 | Accepted |
| [ADR-046](#adr-046--security-command-center-through-plain-authorized-rest-its-severity-is-the-verdict-one-check-in-the-score-coverage-judged-per-project-v19) | Security Command Center through plain authorized REST; its severity is the verdict; one check in the score; coverage judged per project | v19 | Accepted |
| [ADR-047](#adr-047--detection-checks-read-a-seven-day-admin-activity-window-per-project-an-attempt-is-a-signal-an-external-address-escalates-service-accounts-only-v191) | Detection checks read a seven-day Admin Activity window per project; an attempt is a signal; an external address escalates service accounts only | v19.1 | Accepted |
| [ADR-048](#adr-048--organization-policy-exceptions-computed-in-memory-from-one-inventory-listing-policy-analyzer-not-used-v193) | Organization Policy Exceptions computed in memory from one inventory listing; Policy Analyzer not used | v19.3 | Accepted |
| [ADR-049](#adr-049--optional-sources-degrade-gracefully-probe-the-permission-informational-on-a-client-side-refusal-error-only-when-the-service-fails-v192) | Optional sources degrade gracefully: probe the permission, Informational on a client-side refusal, Error only when the service fails | v19.2 | Accepted |
| [ADR-050](#adr-050--general-availability-the-modular-application-becomes-the-default-branch-after-two-release-candidates-and-a-five-day-soak-versions-are-git-tags-v2000) | General availability: the modular application becomes the default branch after two release candidates and a five-day soak; versions are git tags | v20.0.0 | Accepted |
| [ADR-051](#adr-051--semantic-versioning-from-v2000-without-a-reset-a-major-is-a-surface-break-a-candidate-soaks-before-it-earlier-releases-tagged-retroactively-v2000) | Semantic versioning from v20.0.0 without a reset: a major is a surface break, a candidate soaks before it, earlier releases tagged retroactively | v20.0.0 | Accepted |
| [ADR-052](#adr-052--trunk-based-on-a-protected-main-squash-merges-with-conventional-commit-titles-no-long-lived-channels-the-cutover-one-merge-commit-v2000) | Trunk-based on a protected main: squash merges with Conventional Commit titles, no long-lived channels, the cutover one merge commit | v20.0.0 | Accepted |
| [ADR-053](#adr-053--the-stability-surface-and-its-convention--a-versioning-rule-the-maintainers-follow-not-a-support-commitment-v2000) | The stability surface and its convention — a versioning rule the maintainers follow, not a support commitment | v20.0.0 | Accepted |
| [ADR-054](#adr-054--one-version-file-a-release-is-one-pull-request-and-an-annotated-tag-conventional-commits-cis-required-checks-include-the-suite-inside-the-image-v2000) | One VERSION file; a release is one pull request and an annotated tag; Conventional Commits; CI's required checks include the suite inside the image | v20.0.0 | Accepted |
| [ADR-055](#adr-055--every-deployment-builds-the-image-from-the-tag-in-its-own-project-no-published-image-v2000) | Every deployment builds the image from the tag in its own project; no published image | v20.0.0 | Accepted |
| [ADR-056](#adr-056--the-rollout-discipline-zero-traffic-canaries-an-end-to-end-scan-against-a-real-organization-the-worker-shifted-first-promotion-only-on-an-explicit-go-rollback-targets-by-name-v2000) | The rollout discipline: zero-traffic canaries, an end-to-end scan against a real organization, the worker shifted first, promotion only on an explicit go, rollback targets by name | v20.0.0 | Accepted |
| [ADR-057](#adr-057--a-scan-that-cannot-be-queued-is-an-honest-503-never-a-silent-start-or-a-500-v2000) | A scan that cannot be queued is an honest 503, never a silent start or a 500 | v20.0.0 | Accepted |
| [ADR-058](#adr-058--the-frozen-original-is-removed-the-tests-state-the-contract-directly-v2000) | The frozen original is removed; the tests state the contract directly | v20.0.0 | Accepted |
| [ADR-059](#adr-059--the-readme-is-a-landing-page-the-depth-lives-in-docs-scrubbed-claim-by-claim-against-the-code-v2000) | The README is a landing page; the depth lives in docs/, scrubbed claim by claim against the code | v20.0.0 | Accepted |
| [ADR-060](#adr-060--the-logo-on-the-pages-one-inline-svg-template-the-favicon-as-a-data-url-an-animation-driven-by-the-poll-and-additive-to-the-progress-bar-the-test-image-carries-what-tests-pin-v2001) | The logo on the pages: one inline SVG template, the favicon as a data URL, an animation driven by the poll and additive to the progress bar; the test image carries what tests pin | v20.0.1 | Accepted |
| [ADR-061](#adr-061--a-published-tag-whose-build-fails-is-replaced-on-the-fix-commit-while-nobody-has-deployed-it-otherwise-a-new-patch-v2001) | A published tag whose build fails is replaced on the fix commit while nobody has deployed it; otherwise a new patch | v20.0.1 | Accepted |
| [ADR-062](#adr-062--dependencies-move-in-monthly-groups-the-suite-runs-under-the-new-pins-before-the-merge-a-client-major-is-exercised-on-the-canary-v2002) | Dependencies move in monthly groups; the suite runs under the new pins before the merge; a client major is exercised on the canary | v20.0.2 | Accepted |
| [ADR-063](#adr-063--the-scope-shard-keeps-the-organization-wide-reads-a-check-that-reads-project-by-project-is-a-project-check-moved-in-the-order-the-timings-rank-it-v2010) | The scope shard keeps the organization-wide reads; a check that reads project by project is a project check, moved in the order the timings rank it | v20.1.0 | Accepted |
| [ADR-064](#adr-064--post-quantum-readiness-is-judged-by-harvest-relevance-from-the-inventory-alone-key-exchange-and-encryption-now-signatures-as-planning-v2020) | Post-quantum readiness is judged by harvest relevance, from the inventory alone: key exchange and encryption now, signatures as planning | v20.2.0 | Accepted |
| [ADR-065](#adr-065--an-organization-wide-read-that-cannot-move-is-bounded-a-briefing-reads-a-fixed-number-of-pages-and-says-so-v2030) | An organization-wide read that cannot move is bounded: a briefing reads a fixed number of pages and says so | v20.3.0 | Accepted |
| [ADR-066](#adr-066--the-tls-13-share-is-read-from-a-bounded-sample-of-the-load-balancers-own-log-and-written-into-the-row-that-asks-for-it-v2040) | The TLS 1.3 share is read from a bounded sample of the load balancer's own log and written into the row that asks for it | v20.4.0 | Accepted |
| [ADR-067](#adr-067--gke-health-backup-coverage-and-support-dates-are-read-from-the-inventory-and-the-clusters-own-certificate-a-bundled-calendar-is-dated-and-never-drives-a-status-v2050) | GKE health, backup coverage and support dates are read from the inventory and the cluster's own certificate; a bundled calendar is dated and never drives a status | v20.5.0 | Accepted |

## ADR-001 — The modular application built by an app factory (v5)

**Status:** Accepted · **Since:** v5, 2026-09-30

**Context.** The 2025 original was one file, `cloudgauge.py`, holding routes, checks, Google Cloud clients and the report. It had reached the point where a change anywhere risked everything, and the container command had to stay the same for the deployments that existed.

**Decision.** A Flask package built by `create_app()`: `app/routes` (the UI, API and worker blueprints), `app/checks` (one module per pillar, a registry that defines the check plan, a runner that executes it concurrently and reports progress), `app/services` (Google Cloud clients, Cloud Tasks, the results store, Gemini), `app/reporting` (HTML, CSV) and `app/config.py` (settings read once from the environment, with `production`, `development` and `testing` profiles and startup checks). `cloudgauge.py` stays a thin entrypoint; `run.py` is the development server.

**Alternatives.** Keeping the single file and refactoring inside it was the implicit alternative; the notes do not record it being weighed.

**Consequences.** Every later module slotted into this layout (`fanout.py`, `identity.py`, `scoring.py`, `validation.py`); v16 selects blueprints per service role; v20.0.0 made this line the repository's default branch.

**References.** RELEASE_NOTES.md › v5; docs/architecture.md › Project Structure.

## ADR-002 — A refactor proven by parity; Google Cloud faked behind one seam; the suite runs inside the image (v5)

**Status:** Accepted · **Since:** v5, 2026-09-30

**Context.** The refactor had to leave the checks unchanged in substance, and two early defects came from results written under names the category map did not know, so they silently never reached the report.

**Decision.** Every check's plan, order and arguments match the previous line, and a parity suite proves the new report states the same facts. Google Cloud is faked behind one client seam, so the suite needs no network. `cloudbuild.yaml` builds the image, runs the suite inside it and pushes only on success; a test reads the check modules' source so that an unmapped result name fails the build. Production requirements are pinned; the image runs as a non-root user and copies only what runs.

**Alternatives.** Testing against live Google Cloud; a suite outside the image. Neither was taken: the first is slow and non-deterministic, the second lets the image drift from what was tested.

**Consequences.** Parity against the legacy generator stayed the yardstick of the v14–v15 report work, with deliberate divergences excluded explicitly; the in-image suite became a required CI check at v20.0.0 (ADR-054) and bit once when the test image lacked files a test read (ADR-060).

**References.** RELEASE_NOTES.md › v5 › Tests; docs/development.md › Local Development & Testing.

## ADR-003 — Gemini through the Gen AI SDK with automatic model selection (v5)

**Status:** Accepted · **Since:** v5, 2026-09-30

**Context.** A summary tied to a named model stops working the day that model is retired, and the application is deployed by people who will not watch model lifecycles.

**Decision.** Gemini is called through the `google-genai` SDK on Vertex AI, inside the customer's project. `GEMINI_MODEL=auto` picks the newest stable Flash model available to the project; a fixed name remains possible. Generation is on demand (the executive summary, drafted fixes), never part of a scan: the rule engine judges and names resource, property, verdict and fix; the model only drafts, and never writes a finding or a verdict.

**Alternatives.** A fixed model name as the default.

**Consequences.** The summary keeps working across model retirements. Prompts were bounded per check in v8 (ADR-008); the summary moved to the Scorecard in v15.1 (ADR-019); the SDK's next major was adopted under the dependency rule of v20.0.2 (ADR-062).

**References.** RELEASE_NOTES.md › v5; docs/checks.md › AI-Powered Insights.

## ADR-004 — A canary revision runs its own scans: the token audience is not the task URL (v5)

**Status:** Accepted · **Since:** v5, 2026-09-30

**Context.** Zero-traffic canary revisions are reached by a tag URL, and Cloud Run rejects OIDC tokens whose audience is a tag URL, so a canary could not be invoked by its own Cloud Tasks and could not be tested end to end.

**Decision.** `WORKER_AUDIENCE` names the token audience separately from the URL a task is sent to (`WORKER_URL`). A web canary points `WORKER_URL` at the worker canary's tag URL and `WORKER_AUDIENCE` at the worker's main URL, so the pair runs real scans while serving no traffic.

**Alternatives.** Testing canaries only by reading their pages; promoting untested revisions.

**Consequences.** The zero-downtime runbook rests on this: two canaries, an end-to-end scan, then the traffic shift (ADR-056). Kept when the worker became its own service in v16 (ADR-023).

**References.** RELEASE_NOTES.md › v5, v16; docs/operations.md › Updating an Existing Deployment.

## ADR-005 — Sharded scans: Cloud Tasks fan-out, twenty-project shards and one scope shard (v7)

**Status:** Accepted · **Since:** v7, 2026-10-02

**Context.** A single request scanning a thousand projects hung, ran out of memory or tripped API quotas; the user's flow — submit, status page, report — had to stay the same.

**Decision.** `/run-scan` lists the projects. Up to `SCAN_SHARD_SIZE` (20) it scans inline. Beyond that it writes a job manifest, enqueues one `/scan-shard` task per shard plus one scope shard for the checks that read the organization itself, schedules a sweeper and returns within seconds. Shards run under a time budget, `SCAN_MAX_CONCURRENT_SHARDS` at a time, with retries; a shard that fails its last attempt records its checks as Error rows, so one bad shard never costs the whole report.

**Alternatives.** Raising the request timeout and memory; a batch job outside Cloud Run. Neither keeps the single-service deployment and the unchanged user flow.

**Consequences.** The Cloud Run timeout must cover the dispatch deadline (3600 s); concurrency 4 spreads shards across instances; the scope shard grows with the organization and is the first thing to size past a couple of thousand projects (ADR-050 records the measurements; ADR-063 moves the checks that made it grow into the project shards).

**References.** RELEASE_NOTES.md › v7; docs/architecture.md › Scaling to Large Organizations.

## ADR-006 — Fan-in without a database: markers, a deterministic task name, a sweeper (v7)

**Status:** Accepted · **Since:** v7, 2026-10-02

**Context.** Shards finish independently; exactly one aggregation must follow the last one, and a scan must end even when a shard vanishes.

**Decision.** A finished shard writes a marker in the results bucket. The shard that sees a marker for every shard enqueues `/run-aggregation` under a deterministic task name, so two shards finishing together cannot aggregate twice. A periodic `/sweep` task gives vanished shards Error rows and finishes the job. Aggregation merges the shards into the same report an inline scan produces, uploads HTML and CSV and deletes the intermediate files.

**Alternatives.** Counting finished shards in a database. Rejected: nothing is counted, so nothing needs a database.

**Consequences.** A scan always terminates; a partial report is deliberate (980 of 1,000 projects beats no report). Merged and single-task reports are verified equal on the synthetic organization; a shard delivered twice by Cloud Tasks was later seen to clean up and rewrite with an identical result.

**References.** RELEASE_NOTES.md › v7; docs/architecture.md › Architecture Diagram.

## ADR-007 — A synthetic organization is the sizing instrument and the offline rehearsal (v7)

**Status:** Accepted · **Since:** v7, 2026-10-02

**Context.** Sizing claims for thousands of projects need the whole pipeline exercised, and the suite must exercise every check without touching Google Cloud.

**Decision.** `CLOUDGAUGE_ENV=synthetic` and `tools/synthetic_scan.py` run dispatcher, shards, fan-in and report against a generated organization of any size, with configurable latency, error rate and denied projects, behind the same client seam, with an in-memory results bucket. Every release extends the world with its facts, drawn after the existing ones with fictional names only, so earlier facts stay where they were; the synthetic clock is frozen so two runs differ in nothing but what changed.

**Alternatives.** Load tests against a real organization only; a mock per check.

**Consequences.** Used for every sizing claim and as the load test the image deploys; synthetic scans are never exported and never enter the history. The canary against a real organization still catches what synthetic data cannot — protobuf floats, a non-existent asset type, inventory lag.

**References.** RELEASE_NOTES.md › v7, v17, v18.1; docs/operations.md › Load Testing with a Synthetic Organization.

## ADR-008 — A report built for large organizations: one page per category, bounded rows, one self-contained file (v8)

**Status:** Accepted · **Since:** v8, 2026-10-02

**Context.** A 1,000-project report holds tens of thousands of rows; a page grouped by project would have hundreds of groups.

**Decision.** One page per category, checks worst first with a count strip, a summary line per check, and paged, sortable, filterable tables in inline vanilla JavaScript so the report stays a single self-contained file. At most 2,000 rows per table in the page; the CSV at `/report/<job>/<scope>/csv` always holds every row; Gemini prompts read a bounded number of rows per check.

**Alternatives.** Grouping findings by project; loading rows from a server; a framework-built front end.

**Consequences.** HTML size flattens at the row cap; the caps live in `app/reporting/context.py` and `app/services/gemini.py`; a stored report depends on nothing served later — a rule the design system (ADR-016) and the inlined logo (ADR-060) kept.

**References.** RELEASE_NOTES.md › v8; docs/architecture.md › Reports for Large Organizations.

## ADR-009 — Speak of projects, not shards (v9)

**Status:** Accepted · **Since:** v9, 2026-10-02

**Context.** Sharding introduced an implementation concept that had reached the text users read.

**Decision.** Everything a user reads — the status page, the coverage line, error rows — speaks of projects and organization-level checks; the word shard appears only in code and logs.

**Alternatives.** none weighed

**Consequences.** Governs every later coverage sentence and the status page's counts; restated in the architecture page as “shards are an implementation detail”.

**References.** RELEASE_NOTES.md › v9; docs/architecture.md.

## ADR-010 — The job time limit is sized from the scan (v10)

**Status:** Accepted · **Since:** v10, 2026-10-02

**Context.** A sharded job had a fixed six-hour limit, so a large organization could be cut off while its shards were still queued.

**Decision.** The limit is twice the time the queue needs if every shard used its full dispatch deadline, never under six hours; `SCAN_TIME_LIMIT_SECONDS` caps it explicitly. A job still running at its limit is finished with the results it has.

**Alternatives.** Keeping the fixed limit; no limit.

**Consequences.** The dispatcher logs the limit; the sizing table in the architecture page is the operator's guide.

**References.** RELEASE_NOTES.md › v10; docs/architecture.md › Sizing for your organization.

## ADR-011 — Every category has a page, and no page is blank (v12)

**Status:** Accepted · **Since:** v12, 2026-10-03

**Context.** A category with no check rows had a sidebar link and a score but no page; the Overview showed a filter box with nothing to filter.

**Decision.** Every category gets a page. One with nothing to list says so in words; a page whose checks are all hidden by the filter says so and how many matching checks other pages hold. The row filter appears only where there are findings; the CSV link stays everywhere.

**Alternatives.** none weighed

**Consequences.** The empty page's wording moved from “all compliant” to “Not assessed” with the scoring rule of v15.2 (ADR-021).

**References.** RELEASE_NOTES.md › v11, v12.

## ADR-012 — “Projects not checked” instead of silent passes; what cannot be read is an Error, never a finding (v13)

**Status:** Accepted · **Since:** v13, 2026-10-03

**Context.** A per-project check skipped a project whose API call failed rather than stop the scan; the skip was invisible and the check came out Compliant. A reviewer asked whether a failed check was really being called compliant.

**Decision.** Each per-project check collects its skips and writes one Projects not checked record (Error, in its category) listing project, skipped check and reason, in the page and in the CSV. A disabled API that owns the resources is not a skip; a disabled analysis API is. Errors about the request itself are not swallowed. From v18 the rule is general: a read failure is the check's own Error, an API disabled in the scanner's project is an Error naming the fix, and a partial failure costs only the rows it affects.

**Alternatives.** Stopping the scan on the first failure; passing silently.

**Consequences.** An Error is coverage, not a verdict, so the record never moves a score (ADR-021); optional sources follow a graded form of the rule (ADR-049).

**References.** RELEASE_NOTES.md › v13, v18, v18.1; docs/architecture.md › The Pages.

## ADR-013 — Briefings: Informational, outside the score, one row per event (v14)

**Status:** Accepted · **Since:** v14, 2026-10-03

**Context.** The report began showing what Google tells the customer — Service Health incidents, Advisory Notifications — beside what the scan found; these are not the customer's posture.

**Decision.** Such items are briefings: always Informational, never compliant or non-compliant, never in a score; what is scored is whether the customer can receive them. One row per incident or notification naming every project, never one per project, folded across shards. A disabled API or missing permission in the scanner's own project is one Error naming the fix.

**Alternatives.** Scoring the briefings; one row per project.

**Consequences.** Briefings are never compared between scans; the spend briefing (ADR-044) and the platform footprint (v19.1) took the same standing; an unconfigured optional source writes one Informational row saying how to configure it.

**References.** RELEASE_NOTES.md › v14, v18.8, v19.1; docs/architecture.md › The Pages.

## ADR-014 — One remediation convention: an exact Fix from the check, Gemini for the gaps (v14.1)

**Status:** Accepted · **Since:** v14.1, 2026-10-04

**Context.** Three checks had a Fix column while every other finding needed the Gemini button; a reader asked why. There was no good reason — a deterministic fix is more reliable than a generated one wherever a check can compute it.

**Decision.** Every failing finding has one remediation block under its table. A check that knows its fix writes a `Fix` on every row where one exists — the exact `gcloud` line or console path, complete and pasteable, carrying the state an API call would otherwise replace. Gemini is asked only for findings without one, and its answer lands in the same place labelled as a draft. Where the honest fix is not a command, the row says so.

**Alternatives.** A Fix column on the page; Gemini for everything.

**Consequences.** Copy on every fix (v15); the Scorecard tags such checks “fix in report”; since v18 nearly every check carries a Fix; the drafted fixes stayed an on-demand button.

**References.** RELEASE_NOTES.md › v14.1, v17.3, v18, v18.4.

## ADR-015 — A presentation layer over raw rows; nothing shortened at the source (v14.1)

**Status:** Accepted · **Since:** v14.1, 2026-10-04

**Context.** Briefing tables were unreadable at normal widths, and three caps inside checks had cut data before it reached the page or the CSV.

**Decision.** Report tables follow fixed rules — cells wrap at word boundaries, short columns stay on one line, wide tables scroll, long cells clamp with Show more — and briefings get their own layouts in `app/reporting/layouts.py`. Checks never shorten what they found: everything is in the page as text, so filter, sort and print see it, and in the CSV, whose columns stay raw.

**Alternatives.** Truncating in the checks; summarising in the CSV.

**Consequences.** Layout thresholds live in one module; the design system of v14.2 moved the rules onto its table primitive unchanged.

**References.** RELEASE_NOTES.md › v14.1.

## ADR-016 — One design system, inlined into every page (v14.2)

**Status:** Accepted · **Since:** v14.2, 2026-10-04

**Context.** A review of the pages found framework defaults — primary red, green and blue, drop shadows, one type size — that did not read as a product built for enterprise review.

**Decision.** Everything shared lives in `app/templates/_design.css`: tokens (a zinc, rose, amber, emerald and sky palette; Inter and a monospace stack) and primitives, inlined into every page so a stored report depends on nothing served later. Seven rules are held by `tests/test_design.py`: one-pixel borders and never shadows; one primary action per page; status as a dot and a soft pill in a semantic colour, never raw red or green; monospace for anything a machine reads; dense, quiet tables; sentence case.

**Alternatives.** A CSS framework; a stylesheet served separately.

**Consequences.** Data, CSV, API and URLs unchanged byte for byte; the Scorecard, the history page and the logo lockup (ADR-060) were built on the same system; colours live only in tokens and, for the logo, in SVG attributes.

**References.** RELEASE_NOTES.md › v14.2; docs/architecture.md › The Pages.

## ADR-017 — A summary per scan in the results bucket; the next scan compares itself with it (v15)

**Status:** Accepted · **Since:** v15, 2026-10-04

**Context.** A scan knew nothing of the scan before it, so the report could not say what changed.

**Decision.** A finished scan files a small JSON summary under `scopes/<scope>/<scope id>/<time>_<job id>.json` — scores, counts, every check's status, the identity of every row needing work. The next scan lists that prefix once, takes the newest summary that is not its own and renders against it. Only the scan job reads or writes the prefix; the application never deletes summaries; synthetic scans neither compare nor enter the history.

**Alternatives.** A database of scans; comparing full reports.

**Consequences.** About 80 bytes per finding row; a bucket lifecycle rule bounds them if wanted; a missing summary costs only the comparison. The same prefix later fed the history page (ADR-028) and the BigQuery export (ADR-026); fields were added by version (`release`, `requested_by`).

**References.** RELEASE_NOTES.md › v15; docs/history-and-export.md.

## ADR-018 — Comparison rules written so the numbers never flatter or alarm (v15)

**Status:** Accepted · **Since:** v15, 2026-10-04

**Context.** Deltas between scans must not be manufactured by re-estimated numbers, by errors, by newly added checks or by a rule that changed between releases.

**Decision.** Two rows are the same finding when their non-measurement cells match. A check in Error in either scan is not compared; a check only in this scan is “not compared (new check)”, never “all new”; briefings are never compared. Every summary names its release (v15.5): a check absent from a previous scan of the same release compares against an empty result and its rows are New; across releases the rule is conservative and self-corrects at the next scan. A check whose rows or rule changed registers itself in `RESHAPED_CHECKS` with the version and the reason, so the first scan after an upgrade reads “rule changed” rather than resolved or new; a retired check reads “No longer checked”.

**Alternatives.** Marking every row of a new check as new; comparing across rule changes.

**Consequences.** Every release's upgrade notes state the expected Changes card; the BigQuery export's `new` flag uses the same identity.

**References.** RELEASE_NOTES.md › v15, v15.5, v15.6, v16.1, v18.

## ADR-019 — The Scorecard is a one-pager that recomputes nothing (v15.1)

**Status:** Accepted · **Since:** v15.1, 2026-10-05

**Context.** The Overview is the operator's page; a page was needed for the people who will not open the category pages — a quarterly technical review, a leadership update.

**Decision.** `app/reporting/scorecard.py` builds the page from the same context as the category pages. Four stoplights in the existing bands, a since line, Top actions ranked by status, projects affected and findings with the keys shown so the order is never a mystery, and the executive summary generated and read only here. Its exports are built in Python from the same model and embedded in the report.

**Alternatives.** A Fix column in Top actions (it would promise a drafted fix that exists only after a button press); generating the summary on both pages.

**Consequences.** The Overview keeps the operator's tools so the pages do not repeat; Not assessed became a fourth state with v15.2; Google's incidents were later removed from the page (ADR-035).

**References.** RELEASE_NOTES.md › v15.1; docs/architecture.md › The Pages.

## ADR-020 — Deterministic output: the CSV lists tables in the page's order (v15.1)

**Status:** Accepted · **Since:** v15.1, 2026-10-04

**Context.** Under sharding the CSV wrote tables in arrival order — whichever shard finished first — so two scans of an unchanged estate could differ in the file while the page was identical.

**Decision.** Tables come in the page's order, by the check's most severe status and then its name, with a check's records kept together. Columns and rows are unchanged.

**Alternatives.** none weighed

**Consequences.** The same results in two arrival orders produce byte-identical CSV, which a test holds; the output can be diffed between scans.

**References.** RELEASE_NOTES.md › v15.1.

## ADR-021 — Scores count verdicts: an Error is coverage, Organization Policies is one check, Not assessed instead of 100% (v15.2)

**Status:** Accepted · **Since:** v15.2, 2026-10-05

**Context.** One scan showed a category at 25%, the next at 29% with no status change: a transient per-project failure had counted as a failed check. Scores should move when the estate moves, not when an API hiccups. 128 policies had also outweighed twelve checks in one category.

**Decision.** Score = compliant ÷ (compliant + Action Required + Investigation Recommended), bands unchanged. An Error — Projects not checked included — is stated beside the score, never inside it. Organization Policies is one check worth its share of a pass. A category with no verdict is Not assessed, not 100%. A check that answered and found nothing writes a Compliant all-clear row, so coverage is visible. Changes since last scan recompute the previous scan under the current rule.

**Alternatives.** Counting errors against the score; every policy as a check.

**Consequences.** Scores moved once without a delta; the rule has its own module and tests (`app/reporting/scoring.py`); the history page rescores stored summaries under the current rule (ADR-028).

**References.** RELEASE_NOTES.md › v15.2, v15.6; docs/architecture.md › Reports for Large Organizations.

## ADR-022 — Folder and project scans: scope-level checks run without projects, policies resolve nearest-wins, membership is reconciled (v15.3)

**Status:** Accepted · **Since:** v15.3, 2026-10-05

**Context.** The first real folder and project scans showed three things: an empty folder produced an empty report because the runner stopped before any check; a project under a folder showed the organization's policy value because the ancestry was applied in the API's order; and a project moved into a folder was missing from Asset Inventory's folder search for most of an hour while Resource Manager listed it at once.

**Decision.** With no project the runner still runs the scope check plan. Effective policies are walked top-down with the nearest policy winning, as Resource Manager evaluates them. A folder scan lists the folder's direct children with one Resource Manager call and reconciles them with the inventory: a project only Resource Manager lists is scanned, a project only the inventory places there is kept and noted, and a Folder membership row appears only when the two disagree. The scope picker offers active resources only and names folders by path and ID.

**Alternatives.** Walking the folder tree for subfolders (deliberately not added; subfolder projects remain the inventory's word).

**Consequences.** One extra call per folder scan, none otherwise, no new permission; scope-level checks take the scope from v15.6 so a folder scan sees its own resources.

**References.** RELEASE_NOTES.md › v15.3, v15.4, v15.6.

## ADR-023 — Authenticated by default: two Cloud Run services from one image, IAP in front of the pages, the worker internal (v16)

**Status:** Accepted · **Since:** v16, 2026-10-07

**Context.** Every deployment so far was public: anyone with the URL could start scans and read every report. A spike found that Google-issued ID tokens — Cloud Tasks' OIDC tokens included — do not pass Identity-Aware Proxy on Cloud Run with its Google-managed OAuth client, whatever their audience.

**Decision.** One image, two services told apart by `CLOUDGAUGE_ROLE`: web (the UI and API blueprints) behind IAP through `gcloud run deploy --iap` — no load balancer, domain, certificate or OAuth client, access granted as `roles/iap.httpsResourceAccessor` — and worker (internal ingress, invoked only by the service account) running scans and accepting Cloud Tasks alone. `CLOUDGAUGE_ROLE=all` keeps the single public service working but discouraged. `tools/deploy.sh` is the whole, idempotent deployment.

**Alternatives.** One service behind IAP (ruled out by the spike); a load balancer with IAP (more parts for every deployer); staying public.

**Consequences.** Nothing that passes IAP can reach the worker's endpoints; the web service runs small and the worker long; programmatic clients need `tools/iap_token.py`. The split is the reason behind the request hardening of v18.6.1 (ADR-042) applying to both services.

**References.** RELEASE_NOTES.md › v16; docs/security.md › Who can use it; docs/architecture.md.

## ADR-024 — Identity from the verified IAP assertion, never from a plain header (v16)

**Status:** Accepted · **Since:** v16, 2026-10-07

**Context.** Behind IAP the pages should say who is signed in and a scan should record who asked; a service reachable without IAP must not be able to be told a name.

**Decision.** `app/identity.py` verifies the signed IAP assertion — signature against IAP's published keys, issuer, the service's audience, expiry — and takes the email from the verified claims; the plain authenticated-user header is never read. Without a project number, identities count as absent. The requester travels from the task body to the manifest, the report and the summary. Page scripts mark their requests so an expired session gets a 401 and the page reloads to sign in again.

**Alternatives.** Reading the plain email header IAP sets.

**Consequences.** Tests use a stand-in IAP with real keys; reports stored by earlier releases keep a frozen script.

**References.** RELEASE_NOTES.md › v16; docs/security.md.

## ADR-025 — Nothing in the bucket is addressed by a browser: downloads go through the service, behind the sign-in (v16.1)

**Status:** Accepted · **Since:** v16.1, 2026-10-07

**Context.** The status page's CSV link was the one thing v16 left outside IAP — a Cloud Storage URL signed by the service account, valid for an hour for whoever held it.

**Decision.** Every download uses the web service's own route, which streams the file from the bucket in chunks behind the same sign-in as the pages. The service account signs nothing, so it needs no token-creator role on itself.

**Alternatives.** Keeping signed URLs with a shorter life.

**Consequences.** An organization-sized CSV never sits whole in the web service's memory; no link expires; after an expired session the click is a navigation that signs in and resumes. The bucket keeps public access prevention.

**References.** RELEASE_NOTES.md › v16.1; docs/security.md.

## ADR-026 — A record of scans: the BigQuery export is append-only, loaded for free, and can never fail a scan (v17)

**Status:** Accepted · **Since:** v17, 2026-10-22

**Context.** Reports were single documents; dashboards and questions over time needed a record.

**Decision.** Opt-in by `BIGQUERY_DATASET`. The report build stages newline-delimited JSON and starts two load jobs into `scans` (one row per scan with the scores and every check's status) and `findings` (one row per finding row with its stable identity, a `new` flag and the raw row), day-partitioned and clustered, created on first use with field addition allowed, through REST with no new dependency. The build waits a bounded time and the report header says loaded, still running or failed.

**Alternatives.** Streaming inserts (billed, no job to point at); writing from the scan itself.

**Consequences.** Nothing here can fail a scan; synthetic scans are never exported; a backfill tool loads earlier scans; the schema grows by addition only (ADR-053). Load jobs with deterministic names make a retry idempotent.

**References.** RELEASE_NOTES.md › v17; docs/history-and-export.md › The BigQuery export.

## ADR-027 — Scheduled scans post to the worker as the service account, and a scope scans once at a time (v17)

**Status:** Accepted · **Since:** v17, 2026-10-22

**Context.** The record needs filling without anyone clicking, and scans must not pile up on one scope.

**Decision.** Cloud Scheduler posts to `/scheduled-scan` on the worker, authenticated as the service account with the worker's URL as audience and no retries. The endpoint notes the job under `schedules/<scope>/<scope id>.json` and enqueues the ordinary scan task, or answers 409 while the noted job is unfinished. `tools/deploy.sh` and Terraform declare the jobs from one `SCHEDULES` setting. From v18.6.1 `POST /scan` goes through the same single start path and the same note.

**Alternatives.** A scheduler inside the application; allowing concurrent scans of a scope.

**Consequences.** The endpoint is absent from the web service; a scan that never started stops blocking after ten minutes; v20.0.0 made a refused enqueue an honest 503 (ADR-057).

**References.** RELEASE_NOTES.md › v17, v18.6.1; docs/history-and-export.md › Scheduled scans.

## ADR-028 — The history page reads stored summaries, rescored under the current rule, as a document with no script (v17)

**Status:** Accepted · **Since:** v17, 2026-10-22

**Context.** There was no view of a scope's scans over time, and readers needed to know where the record lives.

**Decision.** `/history/<scope>/<scope_id>` reads the summaries filed since v15, newest first within a window, recomputes each scan's scores under the current rule and lists status flips against the previous scan. The chart is inline SVG; tooltips are native. The footer states where scans are kept: summaries and reports in the results bucket, BigQuery when the export is configured.

**Alternatives.** A chart library; reading the BigQuery export (not every deployment has one).

**Consequences.** Every scan on the page opens its report (v20.0.0); a scope with no scans is a 404.

**References.** RELEASE_NOTES.md › v17, v20.0.0; docs/history-and-export.md › The history page.

## ADR-029 — Read-only roles only, nothing on any billing account, and no new organization-level role per release (v17)

**Status:** Accepted · **Since:** v17, 2026-10-22

**Context.** Each release adds checks; each must read through roles the service account already holds, because a per-deployment grant on the organization or a billing account would stall every upgrade and widen what the scanner can do.

**Decision.** One keyless service account holds twelve predefined read-only roles and one custom read-only role on the organization, the roles it needs to run in its own project, and nothing on any billing account; Cloud Build runs as that account, never as the Compute default. A new check reads with what is held, or reads a copy the inventory already carries, or is not built. New APIs may be enabled in the deployment project for read-only calls. Verified before each release by impersonating the account; held by tests that compare Terraform's grants with the script's and forbid Owner or Editor.

**Alternatives.** For spend, weighed and rejected on 2026-10-23: a viewer or recommender role on the billing account, an organization-level custom role, a dedicated billing identity — the tool never asks for a role on a billing account, because that access is centralised in most organizations and a per-deployment grant would stall scans. A new role per release.

**Consequences.** Spend is read from the billing export in BigQuery instead of billing accounts (ADR-044); secrets are judged from the inventory's copy; support cases reuse a held role rather than add one (v19.2); the policy is on the stability surface (ADR-053).

**References.** RELEASE_NOTES.md › v17 and every release after; docs/stability.md › Roles and APIs; docs/security.md.

## ADR-030 — Sharded and inline scans write the same records (v17)

**Status:** Accepted · **Since:** v17, 2026-10-22

**Context.** An organization scan fans out into a scope shard and project shards; an inline scan does everything in one process; both must yield one identical report, or the report would depend on the organization's size.

**Decision.** Checks with an organization half and a project half are split by the registry (`SPLIT_CHECKS`) and write identical all-clear rows so the merge keeps one. Derived checks run at categorization, the one place both kinds of scan pass through. Rows of one check split across shards merge under the worst status, as a single scan writes them. A sharded-against-inline end-to-end test holds the rule.

**Alternatives.** none weighed

**Consequences.** Every new scope-level check declares its shard; the worker's plan is pinned by tests.

**References.** RELEASE_NOTES.md › v17, v17.3, v18, v18.3, v18.8.

## ADR-031 — A check is a pure rule over the API's own JSON, tested on fixtures of real shapes, with a verdict vocabulary (v17.1)

**Status:** Accepted · **Since:** v17.1, 2026-11-05

**Context.** Inherited checks mixed API calls and judgement, read fields that do not exist and matched words that filters never contain.

**Decision.** Every check is a named evaluator over the API's JSON, unit-tested on fixtures of the real shapes, probed against a real organization and Security Health Analytics. Verdicts mean one thing: Action Required is what is wrong, Investigation Recommended is what deserves a look, Informational is outside the score; a record's status is the worst of its rows. The source's own severity is followed where it has one.

**Alternatives.** none weighed

**Consequences.** The v18 revalidation (ADR-036) applied the standard to every inherited check; later releases name their evaluators in the notes.

**References.** RELEASE_NOTES.md › v17.1, v18; docs/architecture.md › Adding a check.

## ADR-032 — IAM reads are permission-based; Google-managed agents and self-bindings are never findings; verdicts by kind of holder (v17.1)

**Status:** Accepted · **Since:** v17.1, 2026-11-05

**Context.** Role-name queries miss custom roles, and Google's service agents hold Editor by design in every project, which made checks impossible to pass.

**Decision.** Impersonation and key powers are found with permission queries over one IAM-policy search, reading each custom role once. Google-managed agents, service-agent roles and an account bound on itself are never listed. The principal's kind grades the verdict: a user-managed service account, consumer account, whole domain or the public is Action Required; a person, a group or a default service account is Investigation Recommended; at the organization, groups are the practice. External identity is measured against the organization's primary domain plus `TRUSTED_DOMAINS`.

**Alternatives.** Querying by role name; listing every holder.

**Consequences.** The convention spread to every identity check through v18.7; CloudGauge's own operator grant shows as Investigation.

**References.** RELEASE_NOTES.md › v17.1, v18, v18.5, v18.7.

## ADR-033 — A release prompted by an incident describes the pattern, never the case; CloudGauge never connects to a cluster (v17.1)

**Status:** Accepted · **Since:** v17.1, 2026-11-05

**Context.** The GKE and identity hardening release was prompted by an intrusion pattern seen in the wild — SSRF in a pod, the node metadata server, a stolen default-account token, token-creator chains, a public control plane. The repository is public.

**Decision.** Nothing that identifies a customer, a case or an incident enters the repository — no names, numbers, addresses, dates or counts — and a word list guards the rule; the release describes the pattern as five stacked posture gaps and the checks that find each. Cluster facts come from one Asset Inventory listing per scope and the audit trail in Cloud Logging; CloudGauge never connects to the Kubernetes API, and runtime detection stays Security Command Center's job.

**Alternatives.** Shipping the detective half in the same release (deferred to v19.1); a four-check hotfix.

**Consequences.** The same rule governs every case-derived check since; the public-repository guardrail test of v18.8.1 (ADR-045) enforces the mechanical part; a person's name found in two image assets before GA was repainted in place rather than the history rewritten.

**References.** RELEASE_NOTES.md › v17.1, v19.1; docs/security.md.

## ADR-034 — Terraform is a second deployment method, tied to the first by tests, that builds no image (v17.2)

**Status:** Accepted · **Since:** v17.2, 2026-11-06

**Context.** Teams whose infrastructure lives in Terraform asked for it; a second description of a deployment rots unless something ties it to the first.

**Decision.** `terraform/` creates what `tools/deploy.sh` creates — the APIs, the service account and its self-binding, the bucket, the queue with the limits the services expect, the two services with IAP — and on request the dataset, the scheduler jobs and the organization roles, which it binds only when `organization_id` is given. It builds no image: the build runs as the account Terraform creates, so a first deployment is two applies around one Cloud Build. It owns image, variables, identity, ingress and IAP, and leaves traffic splits and tags to the operator; deletion protection is on, nothing is force-destroyed, APIs are never disabled on destroy.

**Alternatives.** Terraform building the image; Terraform owning traffic (would fight the canary runbook).

**Consequences.** `tests/test_terraform.py` holds APIs, roles, variables and queue limits equal to the script's and the application's; the module name carries the release (ADR-054).

**References.** RELEASE_NOTES.md › v17.2; docs/operations.md › Method 3.

## ADR-035 — Google's incidents are not the customer's posture; incidents count as evidence on the customer's own assets (v17.3)

**Status:** Accepted · **Since:** v17.3, 2026-11-06

**Context.** A production report listed 42 incidents in 90 days, forty merely related, and the Scorecard said they had impacted the customer. Should a posture report hand a customer a list of Google's incidents?

**Decision.** Nothing about Google's incidents on the Scorecard or in the executive summary. The Service Health briefing defaults to impacted incidents and can be turned off. What the report judges is Incident Exposure: a derived check, with no API call, keyed on the customer's asset — what ran without failover where the product had an incident; the incident is evidence and the asset is the finding's identity, so the window slides and the finding stays.

**Alternatives.** Keeping the full list; scoring incidents.

**Consequences.** The briefing shrank from 42 rows to 4 on the reference organization; footprint checks carry regions and zones to make the join possible.

**References.** RELEASE_NOTES.md › v17.3.

## ADR-036 — Inherited checks are revalidated against today's APIs; a rule must be failable and ask what the cited practice asks; what cannot reach a verdict is retired (v18)

**Status:** Accepted · **Since:** v18, 2026-11-06

**Context.** The refactor had frozen the behaviour of the inherited checks in parity tests and never asked whether the behaviour was right. Several could not be passed, could not be failed, or said something false; one called a recommender that does not exist.

**Decision.** Judge each inherited check against today's APIs and against Security Health Analytics on a real organization, and correct it — rows that disappear were never true. A rule is tightened to what the cited practice (CIS, the detectors) actually asks: a row only where the practice requires it, resources that cannot comply are not judged, built-ins every organization has do not count. A check that cannot reach a verdict, or counts something that is not a posture signal, is retired and reads “No longer checked”. Parity tests that pinned defects are dropped by design.

**Alternatives.** Keeping parity with the original for comfort.

**Consequences.** By v18.1 no check remained at parity with the original; fourteen checks read “rule changed” on the first scan after the upgrade (ADR-018).

**References.** RELEASE_NOTES.md › v18, v18.1.

## ADR-037 — Where checks come from: published guidance and the aggregate pattern of support, scored on one rubric, one theme per release (v18.2)

**Status:** Accepted · **Since:** v18.2, 2026-11-07

**Context.** Two releases had come from one incident pattern, and candidates far outnumbered release slots — a catalogue of gaps, rows mined from Google's published guidance, hundreds of best-practice rules. A release needed a way to choose.

**Decision.** Candidates come from the Architecture Framework and CIS, from Security Health Analytics read as an administrator as the oracle (never granted to the scanner), from Google's best-practice catalogues and from support experience read in aggregate, never by case. Each is scored 0–2 on eight criteria — customer-actionable, deterministic, no new organization role, an exact fix, frequency, severity, cost to collect, not free elsewhere — ships at twelve of sixteen and never with a zero on the first three; where SCC Standard flags the same fact, the report reads the finding rather than recompute it. One theme per release, three to six checks, through the full pipeline. The inherited checks were revalidated first (ADR-036).

**Alternatives.** Importing a best-practice engine's results wholesale (scored zero on role and cost; not shipped); one large combined release.

**Consequences.** Ten themes scored thirteen to fifteen; seven shipped from v18.6 to v19.3 and the roadmap was re-cut to put serverless exposure and folder-level IAM first. The oracle found a false positive in its first use.

**References.** RELEASE_NOTES.md › v18.2–v19.3; docs/roadmap.md.

## ADR-038 — Read from Cloud Asset Inventory at the broadest granularity; re-read fresh where the inventory lags; retry a refused search type by type (v18.2)

**Status:** Accepted · **Since:** v18.2, 2026-11-07

**Context.** Per-resource and per-region calls were slow, needed permissions the account lacks and misattributed results. Measurement showed the inventory's search index had new resources within minutes while the listing took hours and some metadata a day; one unsearchable asset type turned a whole check into an Error.

**Decision.** A check is built from inventory listings under the scanned scope — settings, not events; no cluster credentials, no Kubernetes call. Reads go search-first with the listing as the fallback, and a search the index refuses for one type is retried type by type. State that must be current — maintenance windows, VM metadata, serverless ingress — is re-read from the service API per project that has the resource; the inventory names the projects and stands in when a read is refused, with Projects not checked saying so. Service APIs are read only where the inventory shows the resource; a disabled API means not used there.

**Alternatives.** Inventory-only reads (rejected by measurement); per-resource API calls everywhere.

**Consequences.** Fewer calls and fewer 403s; a finding fixed minutes before a scan is gone from the scan; data freshness is documented for operators.

**References.** RELEASE_NOTES.md › v18.2, v18.3, v18.5, v18.6; docs/architecture.md.

## ADR-039 — Record conventions: fixed columns per check, status from the worst row, Google-managed objects never rows (v18.2)

**Status:** Accepted · **Since:** v18.2, 2026-11-07

**Context.** The first canary of v18.2 wrote wider rows than the table and the CSV header could show, and Google-managed objects would otherwise fill every report.

**Decision.** Each check writes one fixed column set, with variable facts in a Detail column; the record's status is its worst row; Google-managed objects — managed budgets, Google's peers and NATs, service agents, default sinks — are never rows. One listing may feed several records.

**Alternatives.** none weighed

**Consequences.** Row columns are export fields that dashboards query, which is why a check's rows may gain columns but not lose them (ADR-053).

**References.** RELEASE_NOTES.md › v18.2 and later; docs/stability.md › CSV columns.

## ADR-040 — Reference tables ship in the image, can be replaced by URL and amended by overrides, and the report prints their provenance (v18.1)

**Status:** Accepted · **Since:** v18.1, 2026-11-07

**Context.** Operators asked to change the Organization Policies table without a redeploy; two reports must not be compared without knowing what each was scored against; Cloud Armor's rule generations and retired signatures change over time.

**Decision.** The policy table and the Cloud Armor rulesets ship in `assets/` inside the image and are the default. `BEST_PRACTICES_CSV_URL` replaces the policy table from `gs://` or `https://`; an overrides file in the results bucket merges by constraint ID on every scan (replace, add, skip). The report prints a provenance line with source, rows, digest and overrides; an unreadable table or overrides file is the check's Error, never a quietly unscored scan. Where Google's own guidance disagrees with CIS, a Note says which the row follows.

**Alternatives.** Fetching the table from the repository at runtime (the previous default; it tied a deployment to a branch).

**Consequences.** Changes good for everyone go upstream to the bundled table; a release that changes it says so with the digest.

**References.** RELEASE_NOTES.md › v18.1, v18.6; docs/development.md › Customising the policy table.

## ADR-041 — Configuration by environment variables, validated at startup, carried by both deployment paths; the queue is created but never modified (v18.5)

**Status:** Accepted · **Since:** v18.5, 2026-11-11

**Context.** Releases add optional settings; a setting that one deployment method forgets, or that the queue silently disagrees with, surfaces as a scan that retries forever.

**Decision.** Every setting is read and validated once in `app.config` (a bad value fails at startup), exposed by `tools/deploy.sh` and `terraform/` under matching names and documented on the stability page; optional settings default off and the rest of the release works without them. At startup the service creates the queue with the limits the services expect but never modifies an existing one; when limits differ it logs the exact update command. Scans always run through Cloud Tasks, even from a local instance.

**Alternatives.** Reading the environment where used; the application reconciling the queue.

**Consequences.** A generic extra-environment hook carries one-off settings without a new script variable; the variables are part of the stability surface (ADR-053).

**References.** RELEASE_NOTES.md › v18.5–v18.8.1; docs/stability.md › Configuration Reference.

## ADR-042 — Request hardening: identifiers validated at every entry, same-origin for state-changing POSTs, bounded bodies, and the worker verifies its caller (v18.6.1)

**Status:** Accepted · **Since:** v18.6.1, 2026-11-13

**Context.** A security review of the original found object keys built from unvalidated identifiers. IAP says who is in the browser, not which page sent the request; the worker trusted its caller; and the public single-service deployment the documentation still describes has no guard at all.

**Decision.** `app/validation.py` is the one definition of scope, scope ID, job ID, shard and requester, applied at every page, API and worker route (400 before anything is read or written); the results store refuses key parts that are not plain segments. State-changing POSTs require a same-origin fetch, else an Origin or Referer naming the service (403); header-less clients pass, having no victim's browser behind them. Bodies are bounded (413) and API errors uniform. Worker endpoints verify the caller's ID token in-process — signature, audience, expiry, the service account's email — else 401; `WORKER_TOKEN_CHECK=off` is the way back if a front rewrites the token.

**Alternatives.** Relying on Cloud Run IAM alone; a CSRF token in the pages.

**Consequences.** Defence in depth behind IAM in the two-service deployment and the only guard in the public one; malformed tasks fail fast with a logged reason.

**References.** RELEASE_NOTES.md › v18.6.1; docs/security.md › Request hardening.

## ADR-043 — Workload identity conventions: a default service account with privilege is Action Required; a dedicated account is never a row (v18.5)

**Status:** Accepted · **Since:** v18.5, 2026-11-11

**Context.** The default service accounts hold Editor; a VM with the cloud-platform scope or a Cloud Run token reaches every role of its account.

**Decision.** A workload running as a default service account is Action Required when the account holds a privileged role or, for VMs, the broad scope; Investigation otherwise; dedicated accounts are never rows; the fix is a dedicated account. Serverless exposure follows the same grading: a service behind an external load balancer whose ingress still allows direct calls is Action Required, a public service without IAP is Investigation, IAP-fronted and internal services are never rows.

**Alternatives.** none weighed

**Consequences.** One account list and one IAM search serve VMs and serverless alike; event-triggered functions and Autopilot pools are judged through what they run on.

**References.** RELEASE_NOTES.md › v18.5, v18.6.

## ADR-044 — Spend is read from the billing export in BigQuery, with dataset-level access and parameterised, partition-pruned queries (v18.8)

**Status:** Accepted · **Since:** v18.8, 2026-11-16

**Context.** Forecasts, budgets and anomalies need spend, and the one reader of spend Google Cloud offers without a billing-account role is the billing export the account owner already keeps in BigQuery.

**Decision.** `BILLING_EXPORT=<project>.<dataset>` names the dataset; the tables are found by their prefix and several accounts summed. Two queries per scan run in the deployment project, pruned to about a hundred days of partitions, summed in SQL with parameters rather than interpolation and capped in what they return; the grant is dataset reader plus job user in the deployment project. Unconfigured, one Informational row says how to configure it; configured but unreadable is an Error naming the grant.

**Alternatives.** Billing-account roles (ruled out by ADR-029); the Billing API.

**Consequences.** A few megabytes read per scan; the spend briefing feeds the Scorecard's efficiency line without changing the score.

**References.** RELEASE_NOTES.md › v18.8; docs/history-and-export.md › Spend.

## ADR-045 — API attribution by a static client identifier with a one-variable opt-out; no phone-home; a guardrail keeps the public repository clean (v18.8.1)

**Status:** Accepted · **Since:** v18.8.1, 2026-11-16

**Context.** The maintainers wanted aggregate adoption of the open-source solution measured from API usage alone, with nothing added to what leaves a deployment — no finding, no configuration, no organization metadata.

**Decision.** `cloud-solutions/cloudgauge-v<release>` is appended to the user agent of every Google Cloud API call through one helper per SDK family; Terraform adds the matching provider metadata; `CLOUDGAUGE_DISABLE_ATTRIBUTION=true` turns it off and nothing else changes. Bucket, queue, export and Vertex AI calls stay inside the customer's project. A packaging test fails the suite if any tracked text file carries an internal shortlink, hostname or analytics name.

**Alternatives.** A phone-home or usage endpoint (ruled out by the constraint).

**Consequences.** gRPC clients needed a channel-level agent; the guardrail's first run found one internal link, which was replaced; the identifier carries the release from the single VERSION file (ADR-054).

**References.** RELEASE_NOTES.md › v18.8.1; docs/security.md › Privacy & API Attribution.

## ADR-046 — Security Command Center through plain authorized REST; its severity is the verdict; one check in the score; coverage judged per project (v19)

**Status:** Accepted · **Since:** v19, 2026-11-17

**Context.** The image's discovery documents have no SCC v2 and the Security Center Management API serves none; until v19 the report said only whether SCC was on. The organization's own service list reads inherited and disabled while a project has detectors on — the project is the level that tells the truth.

**Decision.** Findings and services are read through plain authorized REST with retries, paging and a cap. Active, unmuted findings are listed one row per class, category and severity with SCC's severity as the verdict; a coverage column names the report's own record for the same fact; threat-class findings read as SCC's domain, not a gap. One check in the score whatever it lists. Detector coverage reads each service's effective enablement at the project and judges per project, so a sharded scan reads as a single one.

**Alternatives.** A discovery-based client (unavailable); judging detector coverage against the whole scope (the first cut, rejected by the shard harness).

**Consequences.** No new role; one API enabled by the deployments; the coverage map is maintained with the checks.

**References.** RELEASE_NOTES.md › v19, v19.3.

## ADR-047 — Detection checks read a seven-day Admin Activity window per project; an attempt is a signal; an external address escalates service accounts only (v19.1)

**Status:** Accepted · **Since:** v19.1, 2026-11-17

**Context.** Until then the report judged configuration; the detective half of the intrusion chain needed what was done. A probe showed that reading the organization's log returns only the organization's own entries.

**Decision.** One log read per project, Admin Activity of the last seven days, newest first and capped, with a capped read saying so in every row. Google's own principals are excluded; a refused call counts, because an attempt is a signal; caller addresses are classed by spelled-out ranges rather than a library whose meaning moved between releases. An external address escalates to Action Required for service accounts only — people work from laptops. Data Access logs are not read, and the all-clear says so.

**Alternatives.** Reading at the organization (rejected by the probe); escalating a person's binding from outside (dropped after the probe showed what it would flag).

**Consequences.** Detective rows age out after seven days, which the end-to-end checks that use probe events must respect (ADR-056).

**References.** RELEASE_NOTES.md › v19.1.

## ADR-048 — Organization Policy Exceptions computed in memory from one inventory listing; Policy Analyzer not used (v19.3)

**Status:** Accepted · **Since:** v19.3, 2026-11-17

**Context.** Organization Policies judges policies as effective at the scanned resource and could not see a folder or project overriding a guardrail.

**Decision.** One listing of organization-policy assets under the scope plus one of its folders and projects; the effective policy of every container is computed in memory with Resource Manager's rules; one row per policy set below the scope that weakens a held guardrail, attributed to the nearest container that sets it, with verdicts from the report's own evaluator. One check in the score; no per-project call.

**Alternatives.** Policy Analyzer — premium-only and quota-bound; dropped.

**Consequences.** The all-clear names the policies it checked, after a release candidate's bare count read like a finding with a hole in it.

**References.** RELEASE_NOTES.md › v19.3, v20.0.0.

## ADR-049 — Optional sources degrade gracefully: probe the permission, Informational on a client-side refusal, Error only when the service fails (v19.2)

**Status:** Accepted · **Since:** v19.2, 2026-11-17

**Context.** Support cases were planned as the first new organization-level role; the survey found a held role already carries the permission. Without the permission the API answers an empty result indistinguishable from no case, and a deployment without the API or the permission had to lose nothing but the two records' content.

**Decision.** No new role and no opt-in flag. The check probes its permission before the search; a disabled API or any other 4xx is Informational with the exact command; only a 5xx or a network failure is an Error. Titles and metadata only; no case means Informational and the score never moves.

**Alternatives.** A new organization-level role; an opt-in flag.

**Consequences.** The pattern is the model for later optional sources; the roadmap row was rewritten.

**References.** RELEASE_NOTES.md › v19.2.

## ADR-050 — General availability: the modular application becomes the default branch after two release candidates and a five-day soak; versions are git tags (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** The modular application had been the shipped one since v5 while the 2025 single-file original remained the repository's default branch. The sharded path had last been measured before the v17–v19.3 checks made reports about ten times larger.

**Decision.** Move the modular line onto `main` with no new check, role or API, after two release candidates and five unattended days of the daily scheduled scans of a real organization and a sandbox project without an Error record. From the tag on, the image tag is the git tag: `v17.0.0`–`v19.3.0` were tagged retroactively as pre-releases, the development branches archived as tags. Scale was re-measured through the deployed path — 500 and 1,000 synthetic projects as a separate Cloud Run service with the worker's settings, not as a canary of production, because a zero-traffic deploy still rewrites the service template and would have left synthetic variables one traffic shift from production during the soak — and the sizing table states report sizes and that the scope shard is the first thing to size past a couple of thousand projects. The soak gate was shortened from seven days to five for an external date, with the trade-off written down: the two unwaited days would have added more of the same signal, and the runtime had been in production since v19.3.

**Alternatives.** Shipping GA from the development branch and leaving the original as default; a longer soak.

**Consequences.** Pre-v18.1 deployments that fetched the policy table from a branch must upgrade; the first upgrade with scheduled scans exposed a flag bug in the deploy script, fixed before the tag; splitting the scope shard is the roadmap's first item after GA.

**References.** RELEASE_NOTES.md › v20.0.0; docs/roadmap.md; docs/architecture.md › Sizing for your organization.

## ADR-051 — Semantic versioning from v20.0.0 without a reset: a major is a surface break, a candidate soaks before it, earlier releases tagged retroactively (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** Thirty-nine release notes were already public, so a reset to 1.0.0 would have contradicted them; exports and the Changes card key on check names; there were no tags, Releases or CI before GA.

**Decision.** `v20.0.0` is GA. A major is a break of the stability surface (ADR-053): a variable or required role or API removed or renamed, an incompatible export schema, a check renamed. A minor is additive — a new optional API or role only if the feature degrades gracefully without it. A patch is fixes, dependencies and documentation. Breaking changes go through a release candidate (`-rc.N`) that soaks on scheduled scans; deprecations are announced in a minor and removed in the next major. `v17.0.0`–`v19.3.0` were tagged retroactively as pre-releases built from their notes, and a ruleset protects the `v*` tags.

**Alternatives.** A `v1.0.0` reset; tagging only from GA on; GA with more breadth first (six more weeks of releases before a tag).

**Consequences.** GA added no check, role or API; the first post-GA patches (v20.0.1, v20.0.2) followed the rule; the branches of the old line were archived as tags.

**References.** docs/stability.md; RELEASE_NOTES.md › v20.0.0; docs/roadmap.md.

## ADR-052 — Trunk-based on a protected main: squash merges with Conventional Commit titles, no long-lived channels, the cutover one merge commit (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** The modular line had lived on a branch for thirty-nine releases while `main` was the original; `beta` and `dev` were stale channels; the cutover had to keep the release commits readable.

**Decision.** `main` is the only long-lived branch and is always releasable; work lands from short-lived branches by squash merge under a ruleset that requires the CI checks; `release/vN` branches exist only when someone needs a patch on an older major. The cutover merged `main` into the line with an ours-merge first so the tree was exactly what CI had validated, then one merge commit with the administrator bypass — the one time either was used — and the old branches were archived as tags and deleted once the announcement was out.

**Alternatives.** Rebasing the line onto `main`; keeping `dev` and `beta` as channels.

**Consequences.** Code scanning met the code at the cutover pull request and its findings were fixed or dismissed with reasons; every later change is one squash commit whose title is the changelog line (ADR-054).

**References.** RELEASE_NOTES.md › v20.0.0; docs/development.md.

## ADR-053 — The stability surface and its convention — a versioning rule the maintainers follow, not a support commitment (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** GA had to say what a deployment, a dashboard or a script may rely on, in a project that is open source and carries no formal support.

**Decision.** `docs/stability.md` lists the surface: environment variables, Terraform variables and outputs, roles and APIs, the export schema, the CSV columns, every check name and the routes. Removing or renaming any of them is announced in the release notes at least one minor release ahead and ships only in a major; additions and optional variables are free; a check's rows may gain columns but not lose them; the export schema grows by addition only; a check that needs a new role or API is a surface change. The page calls this a convention the maintainers follow, deliberately not a contract or a service level: the release notes are the only notice. The support posture matches: the latest minor is supported, there is no long-term-support line, security fixes ship as a patch on `main`, upgrading is never a reinstall, and vulnerabilities are reported privately through `SECURITY.md`.

**Alternatives.** Calling it a contract (dropped: a free, open-source product without formal support should not speak of one); no written surface.

**Consequences.** A surface change is a `feat!:` pull request; the tests that pin routes, check names, columns and schema are the surface's enforcement.

**References.** docs/stability.md; RELEASE_NOTES.md › v20.0.0.

## ADR-054 — One VERSION file; a release is one pull request and an annotated tag; Conventional Commits; CI's required checks include the suite inside the image (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** The report's footer and every scan summary carry the release (it is how a scan tells a new check from one with nothing to check); Terraform's provider metadata takes constants only; the squash commit is what reaches `main`.

**Decision.** `VERSION` at the root is read by `app/config.py` and copied into the image; `terraform/versions.tf` carries the same number by hand and tests hold both to the newest release-notes section. A release is one pull request that bumps the three; once merged, an annotated tag on `main` triggers the release workflow, which checks the tag against the commit's VERSION and publishes the GitHub Release from the notes — a pre-release on a suffix. Pull request titles are Conventional Commits, so `git log main` reads as a changelog. Four required checks: lint and suite on the image's Python and the newest, Terraform validation, and the application and test images built with the suite run inside.

**Alternatives.** A version in code; Terraform reading the file (not possible); an automated release bot (its bump conflicted with the hand-written notes and the test that pins VERSION to their newest heading); CI on the image's Python alone (a standard-library function had changed meaning between versions once, so the suite runs on the image's Python and the newest).

**Consequences.** Nothing is built by the release itself; deployments reference the tag; a tag whose build fails is a broken release (ADR-061).

**References.** docs/development.md › Cut a release; RELEASE_NOTES.md › v20.0.0; .github/workflows.

## ADR-055 — Every deployment builds the image from the tag in its own project; no published image (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** Distributing a built image adds a supply-chain surface — signing, provenance, scanning — that the project was not ready to carry at GA.

**Decision.** All three deployment methods build in the deployer's project from the tag: the deploy script with `TAG=vX.Y.Z`, the console steps from a fork, Terraform with `?ref=vX.Y.Z` and its printed build command. The build runs the suite inside the image (ADR-002), so a tag that fails its own build is a broken release. A published image is a later, separate decision.

**Alternatives.** Publishing images at GA.

**Consequences.** Every rollout is a build from the tag; the v20.0.1 tag's failure was found by that build, not by CI, which is why the test image's contents are now tested (ADR-060, ADR-061).

**References.** docs/operations.md; RELEASE_NOTES.md › v20.0.0.

## ADR-056 — The rollout discipline: zero-traffic canaries, an end-to-end scan against a real organization, the worker shifted first, promotion only on an explicit go, rollback targets by name (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** Every version since v5 was rolled out the same way on the reference deployment; GA wrote the practice down so it outlives the people who followed it.

**Decision.** Build from the tag with the suite inside the image. Deploy both services as tagged revisions at zero traffic, the web canary pointed at the worker canary (ADR-004). Run the end-to-end scan against a real organization and compare the report fact for fact with the previous release's. Shift traffic worker first, then the web service in two steps, finalize with the deploy script so every variable and scheduled scan is re-asserted, then remove the tags. Where a rule is new, sandbox probes create the facts it must find and are torn down afterwards. Promotion happens only on the maintainers' explicit go; rollback targets are recorded by revision name and date, never by number, because Cloud Run's numbers are not monotonic. During a soak, a fix in the image means a new release candidate and the clock restarts; a fix outside the image ships without one when the release deploy itself exercises it. Each release leaves a record: notes, roadmap row, rollout record.

**Alternatives.** Deploying to traffic and watching; promotion by schedule.

**Consequences.** The end-to-end script grows with each release and is the gate for risky changes (a dependency major, ADR-062). Detective probe rows age out of the seven-day window (ADR-047), so the script runs without them unless a release changes detection and the probes are replayed.

**References.** docs/operations.md › Updating an Existing Deployment; RELEASE_NOTES.md (intro).

## ADR-057 — A scan that cannot be queued is an honest 503, never a silent start or a 500 (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** A transient Cloud Tasks answer once reached a person as a 500, and a retry after a lost answer could have started a scan twice.

**Decision.** Every enqueue retries the transient errors with exponential backoff for up to thirty seconds; the task is named after the job, so a retry after a lost answer meets “already exists” and never starts a scan twice. What still fails is a 503 in the shape of the 409 page, with Retry-After and a JSON body for clients, and nothing started or noted — the scope's job note is written only after a successful enqueue, so a refusal never leaves the scope locked. The scheduled-scan endpoint answers the same way and the next scheduled run is the next attempt.

**Alternatives.** Retrying inside the scheduler job; swallowing the error.

**Consequences.** `/scan` is documented as 409 or 503 on the routes table.

**References.** RELEASE_NOTES.md › v20.0.0; docs/stability.md › Routes.

## ADR-058 — The frozen original is removed; the tests state the contract directly (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** The repository carried the frozen pre-refactor application and 48 tests comparing the two applications — seven thousand lines whose only purpose was parity with code nobody ran.

**Decision.** Remove them. What those tests encoded is stated directly: the HTTP contract of the web routes, the pinned URL map, the production startup, the worker's writes, the pinned check plan. A guard test forbids a reference to the frozen modules from growing back.

**Alternatives.** Keeping the parity suite as a safety net.

**Consequences.** The tests are the specification; the routes test pins the routes the stability page lists.

**References.** RELEASE_NOTES.md › v20.0.0.

## ADR-059 — The README is a landing page; the depth lives in docs/, scrubbed claim by claim against the code (v20.0.0)

**Status:** Accepted · **Since:** v20.0.0, 2026-11-24

**Context.** The README had grown into the whole manual and some of it described a service that never existed in this line.

**Decision.** A short README that says what CloudGauge is, how to deploy it three ways and where to read more; eight pages under `docs/` hold the depth, each cross-referenced by section; every claim was checked against the code before GA and the wrong ones corrected.

**Alternatives.** One long README; a documentation site.

**Consequences.** Terraform outputs and the deploy script point at the pages that hold their sections; this log is the ninth page.

**References.** RELEASE_NOTES.md › v20.0.0; README.md › Documentation.

## ADR-060 — The logo on the pages: one inline SVG template, the favicon as a data URL, an animation driven by the poll and additive to the progress bar; the test image carries what tests pin (v20.0.1)

**Status:** Accepted · **Since:** v20.0.1, 2026-11-27

**Context.** The mark was refreshed; the pages inline everything and a stored report must stay self-contained; the status page already had a progress bar and percentage that were not to change. The first build of the tag failed because the test image did not carry the two logo files the new design test pinned the templates to.

**Decision.** `app/templates/_logo.html` holds the mark (the icon's nine rectangles, in order) and the wordmark (the logo file's outlines), with colours as SVG attributes so the stylesheets keep to the design tokens; every page carries the mark as an inline favicon. On the status page the brand row is the lockup and the tiles slide like a puzzle cube between polls, locking into the logo in a fixed order as the polled progress grows, so 100% is the logo; bar, percentage and task line are untouched; under reduced-motion nothing slides. The test image copies the two asset files, and a packaging test holds every asset file a test reads to the test image.

**Alternatives.** A static file route (the application serves none); a bitmap; replacing the progress bar with the animation (the maintainers wanted it additive).

**Consequences.** v20.0.2 put the lockup on every page; any asset a test reads must now be declared in the test image.

**References.** RELEASE_NOTES.md › v20.0.1, v20.0.2.

## ADR-061 — A published tag whose build fails is replaced on the fix commit while nobody has deployed it; otherwise a new patch (v20.0.1)

**Status:** Accepted · **Since:** v20.0.1, 2026-11-27

**Context.** Within the hour of publishing `v20.0.1`, its Cloud Build failed at the test stage (ADR-060). The deploy script and the Terraform build both run that build, so the tag could not be installed the documented way.

**Decision.** Fix forward on `main`, then delete the Release and the tag and re-create `v20.0.1` on the fix commit, because the API-usage signal showed no deployment from the tag and the application was unchanged. Had anyone deployed it, the fix would have shipped as a new patch with the broken tag marked superseded.

**Alternatives.** A new patch version immediately (weighed, and chosen against to keep one version for one release).

**Consequences.** The test image's contents are now tested, so the failure cannot recur in that form; rewriting a tag remains the exception, with the condition stated here.

**References.** RELEASE_NOTES.md › v20.0.1 › Tests.

## ADR-062 — Dependencies move in monthly groups; the suite runs under the new pins before the merge; a client major is exercised on the canary (v20.0.2)

**Status:** Accepted · **Since:** v20.0.2, 2026-11-27

**Context.** The month's dependency group included the Gemini client's next major; unit tests fake Google Cloud, so only a live call proves such a client.

**Decision.** Dependabot's grouped updates are evaluated during a soak, never just before a release candidate, and merged after the suite runs green under the new pins in a fresh environment and inside the image; the image's interpreter is a stability-surface choice and is not bumped by a bot; a release follows, and its end-to-end scan exercises every feature that calls the changed client — for the Gemini client, the executive summary and the drafted fixes — before promotion. A cosmetic change may share the release.

**Alternatives.** Merging on CI alone; pinning the old major.

**Consequences.** The release notes name every bump; the canary script gained the drafted-fixes call.

**References.** RELEASE_NOTES.md › v20.0.2 › Dependencies.

## ADR-063 — The scope shard keeps the organization-wide reads; a check that reads project by project is a project check, moved in the order the timings rank it (v20.1.0)

**Status:** Accepted · **Since:** v20.1.0, 2026-12-10

**Context.** The scope shard's time grew by about a second a project (ADR-050: 8 minutes at 500 synthetic projects, 17 at 1,000) and would pass its 20-minute budget from some 1,200 projects, while an external deployment had scanned 8,586. Per-check timings in every shard marker (v20.1) showed the shard's time to be one check's, not the sum: its 48 checks run fifteen at a time, and one — Serverless Exposure, 1,008 of the shard's 1,013 seconds at 1,000 projects — read the organization's inventory once and then every project's APIs one by one; four more did the same at 0.26–0.58 s a project (Synthetic and SLO Coverage, VM Service Accounts, Serverless Cost Hygiene, GKE Credential Exposure), the rest were under 0.17 s a project. No HTTP 429 answer was seen in any measured run.

**Decision.** The scope shard keeps the checks that read the organization in one or a few calls. A check whose work grows with the number of projects — one that lists or reads project by project — is a project-level check: it takes the project list, runs in the project shards of a sharded scan and over every project inline, reads what it read before per project (its inventory listing and its IAM search scoped to the project, the same APIs after them, the backoff on the searches) and writes the same rows either way (ADR-030). The checks move in the order the timings rank them, one pull request each, the harness and a real organization re-run after each: Serverless Exposure with Serverless Service Accounts first, then Synthetic and SLO Coverage, VM Service Accounts, Serverless Cost Hygiene and GKE Credential Exposure for v20.1.0; the slower-growing rest when the figures call for it. No new environment variable.

**Alternatives.** Splitting the scope shard into several scope tasks by check group (weighed first and dropped once the timings were in: checks already run side by side, so a group buys no time against a single check that alone exceeds the budget, and the per-group timings it promised the markers already carry per check); parallelising the loops where they stand (bounded by one instance's CPU, and it concentrates every project's calls in one task); a per-caller rate guard on the Asset Inventory and Resource Manager calls now moved to twenty-five concurrent shards (deferred: nothing measured could set its limit — the 429 counter in every marker is the alarm, and the project shards already read those APIs per project for other checks).

**Consequences.** After the five moves the scope shard's slowest check grows at about 0.17 s a project, so the default budget holds to roughly 7,000 projects and `SHARD_TIME_BUDGET_SECONDS=1800` to about 10,000; the project shards absorb the work without growing (about 2.6 s a project spread over fifteen workers under a six-minute check). The moved checks' records come from several shards and merge as the other project checks' do; a listing that fails for one project is a line under *Projects not checked*, not an Error record for the whole check — and a project the scanner cannot read is such a line too, as it is for every project check, where the scope-wide inventory used to show its workloads regardless. `SCOPE_LEVEL_CHECKS` shrinks with each move and the worker's plan pins change with it.

**References.** RELEASE_NOTES.md › v20.1.0; docs/architecture.md › Sizing for your organization (*The scope shard*, *What a shard records*).

## ADR-064 — Post-quantum readiness is judged by harvest relevance, from the inventory alone: key exchange and encryption now, signatures as planning (v20.2.0)

**Status:** Accepted · **Since:** v20.2.0, 2026-12-17

**Context.** By December 2026 the pieces of a post-quantum migration are real settings in the APIs the tool already reads: an SSL policy's `postQuantumKeyExchange` (`DEFAULT`, `DEFERRED`, `ENABLED` — Google's load balancers negotiate the hybrid X25519MLKEM768 exchange with TLS 1.3 clients by default since October 2026, so only `DEFERRED` opts out), Cloud KMS's `ML_KEM_768`, `KEM_XWING` and `PQ_SIGN_ML_DSA_*` algorithms, the certificate PEM in the inventory copy of a Compute SSL or Certificate Manager certificate, a Certificate Authority Service CA's `keySpec`. The tool judged *weak* TLS (Load Balancer Edge, below 1.2) and key *rotation* (KMS Keys, symmetric only) but never key *algorithms*. The readiness tooling seen in the field folds algorithms, exposure and data-sensitivity labels into one 0–100 score per asset, probes endpoints with `openssl` from the operator's machine, scans source trees, and tends to score "no SSL policy" as the worst case — a reading two months out of date. A sandbox probe (17 December) confirmed every field the rules need in the inventory's search index within minutes of creation, and that an asymmetric KMS key carries no `primary` there — only its `CryptoKeyVersion` assets say what is enabled.

**Decision.** Two records from one inventory read under the scope, split by what a recorded session or ciphertext is worth to a future quantum computer. *Post-Quantum Key Exchange* holds the harvest-now-decrypt-later cases and can be Action Required: an external HTTPS or SSL endpoint whose policy defers the hybrid exchange (Action Required), one that still accepts TLS 1.2 (Investigation — the exchange is TLS 1.3-only, and the fix is to measure the TLS 1.3 share before raising the floor), an external HTTPS backend service that does not log `tls.protocol` and `tls.cipher` (Informational — the measurement's prerequisite), a KMS key with an enabled classical decryption or key-agreement version (Investigation), and one Informational line counting the endpoints already hybrid. *Post-Quantum Signatures* is planning and never Action Required: self-managed certificates below the CNSA 2.0 transition floor (RSA-3072 / P-384), Certificate Authority Service CAs below or at it, classical KMS signing keys, `HMAC_SHA1`. Keys are judged by their enabled versions, never by a template; Google-managed certificates are not judged; post-quantum algorithms produce no row; the records open no connection, read no logs and scan no code. The rule set is the tool's own, written over the inventory; the check is scope-level under ADR-063 (no per-project call) and adds two names and one pinned dependency (`cryptography`, already present through `google-auth`) to the stability surface.

**Alternatives.** One record with a composite score (rejected: the report speaks in verdicts with a fix, and a score hides that a certificate and a key exchange call for different urgency); scoring "no SSL policy" as non-compliant for post-quantum readiness (rejected as factually stale: the default negotiates the hybrid exchange); judging KMS keys by `versionTemplate.algorithm` from the `CryptoKey` asset (rejected: a key whose versions are all destroyed would be reported forever, and the probe project already had three such keys); reading the TLS 1.3 share from the load-balancer logs now (deferred to a later release: a bounded Logging read per external endpoint that logs the fields, worth adding once the visibility row has shown which deployments log them); a live TLS probe from the worker and a source-repository scan (rejected: outside the tool's model — it reads Google Cloud APIs and nothing else); a sensitivity weighting from bucket and dataset labels (rejected: too loose to drive a status).

**Consequences.** Two new check names in Security & Identity, one more inventory read in the scope shard (nine small asset types, plus `CryptoKeyVersion`, whose count grows with rotated symmetric keys — one page per 500 versions), `cryptography` named in `requirements.txt`. Organizations with external HTTPS load balancers will see an Investigation row per endpoint that accepts TLS 1.2 (most do today) and an Informational row per backend service without the TLS fields; the first is the record's purpose, the second costs nothing. The status split is a commitment: a signature finding cannot be promoted to Action Required without a new decision. The TLS 1.3 share, when it comes, is a third row of the first record, not a new record.

**References.** RELEASE_NOTES.md › v20.2.0; docs/checks.md › Post-Quantum Key Exchange, Post-Quantum Signatures; NIST IR 8547 (transition to post-quantum cryptography standards: deprecation after 2030, disallowance after 2035); NSA CNSA 2.0; ADR-063 (the scope shard keeps the organization-wide reads).

## ADR-065 — An organization-wide read that cannot move is bounded: a briefing reads a fixed number of pages and says so (v20.3.0)

**Status:** Accepted · **Since:** v20.3.0, 2026-12-22

**Context.** After the five moves of ADR-063 the scope shard's time grew with four organization-wide reads at about 0.17 s a project. Measured by call rather than by second (v20.3), three of them grew for removable reasons — a `sinks.list` per project where one `LogSink` listing serves, a `roles.get` per custom role and an IAM search per target where one `Role` listing and batched searches serve, a per-project Compute refresh that belongs in the project shards — and one did not: Platform Footprint's all-types search of the inventory, whose pages grow with the assets an organization indexes, not with a loop the tool wrote. The reference organization indexes about 900 assets a project (Cloud Run revisions, registry images, Kubernetes RBAC objects, enabled services) at 0.47 s a page of 500; at that density 7,000 projects are some 4,200 pages, 33 minutes for one briefing. Cloud Asset Inventory has no count or aggregation API, the search's page is capped at 500, and a BigQuery export of the inventory is an asynchronous job with its own dataset and permissions — a different product.

**Decision.** An organization-wide read that cannot be moved to the project shards and cannot be made smaller is **bounded by a fixed page budget and says so in its own record**. Platform Footprint reads at most `PAGE_BUDGET` pages (400 of 500: 200,000 assets, about three minutes) of the all-types search; the enabled-service assets it used to read again in a third search are taken from that search (the index returns them there, checked live). When the budget is reached, the projects are still counted in full from their own cheap search (one result a project) and a first line, *Counted*, states how many assets the other lines cover and that the index holds more; under the budget nothing changes. The budget is a constant, not a setting: a reader who needs the complete page narrows the scope to a folder, which the line says. The rule generalises: a briefing may be partial if it is honest about it; a verdict never is — a check that judges resources reads them all or reports the project it could not read.

**Alternatives.** An unbounded exact count (rejected: one briefing would take the whole shard budget past a few thousand projects of this density, and a briefing is not a verdict); per-family searches with a cap each (rejected: the same total pages, more calls, and the heavy families — Kubernetes objects, revisions, images — are exactly the ones a cap would cut); `assets.list` with no content at 1,000 a page (rejected: it halves the pages but loses the location and state fields the Regions line is made of); sampling or a BigQuery export (rejected: a new surface for a briefing); a variable for the budget (rejected: nothing measured calls for tuning it, and the stability surface grows with every variable).

**Consequences.** Platform Footprint's cost is bounded at about three minutes whatever the organization; organizations under 200,000 indexed assets see no change; above it the briefing opens with the *Counted* line and the family lines are partial in the index's order, while the Projects line stays exact. The scope shard's remaining growth is the pure listings (a few hundredths of a second a project), so the default budget holds well past 10,000 projects — the figure is re-measured and written in the release notes. Any future organization-wide briefing follows the same rule: moved if it loops, listed once if it can, bounded and labelled if it cannot.

**References.** RELEASE_NOTES.md › v20.3.0; docs/checks.md › Platform Footprint; docs/architecture.md › Sizing for your organization; ADR-063 (the scope shard keeps the organization-wide reads).

## ADR-066 — The TLS 1.3 share is read from a bounded sample of the load balancer's own log and written into the row that asks for it (v20.4.0)

**Status:** Accepted · **Since:** v20.4.0, 2026-12-29

**Context.** ADR-064 left the one number the *TLS 1.2 still accepted at the edge* row depends on — the share of clients that negotiate TLS 1.3, below which raising the floor to 1.3 cuts real traffic — to the operator, and said it would come as a third row of *Post-Quantum Key Exchange*. The negotiated protocol exists in one place: the load balancer's request log, as `jsonPayload.tls.protocol` (`TLSv1.3`, `TLSv1.2`, `TLSv1.1`, `TLSv1`), written only when the backend service logs the optional TLS fields; the load-balancing metrics carry no TLS label and no deployment can be assumed to have a log-based metric. A probe on 2026-12-28 settled the shape: the entries sit in the forwarding rule's project under `resource.type="http_load_balancer"` with `resource.labels.forwarding_rule_name`, and one `entries.list` page of the newest 1,000 such entries costs 1.5–2 s and about a megabyte with a partial response. The Logging API allows 60 `entries.list` calls a minute to the calling project, shared with Detection's reads (v19.1). ADR-063 and ADR-065 forbid a read that grows with the project count or has no bound.

**Decision.** The share is **read, from one page of the load balancer's own log per endpoint, and written into the existing Investigation row** rather than a third row. For every external HTTPS endpoint below the TLS 1.3 floor (not `DEFERRED` — that row needs no measurement — and not at 1.3) at least one of whose backend services logs the TLS fields, the check makes one `entries.list` call in the forwarding rule's project: the newest `SAMPLE_SIZE` (1,000) requests of the last `SAMPLE_DAYS` (7) days filtered by forwarding rule and `jsonPayload.tls.protocol:*`, never a second page, counted by protocol. The row's Detail then states the sample's span and mix (*"The 236 requests logged since 2026-12-28 06:31 UTC: 79% TLS 1.3, 21% TLS 1.2 — legacy clients still appear"*, or *"were all TLS 1.3 — the floor can be raised"*, or *"no request logged with the TLS fields in the last 7 days"*); its status stays Investigation, because the floor is still 1.2 and the measurement says what to do about it. The read is bounded by construction: at most `SAMPLED_ENDPOINTS` (100) endpoints a scan, taken in exposure order (no policy or a TLS 1.0 floor, then 1.1, then 1.2, then by project and name), `SAMPLERS` (2) in flight with call starts `SAMPLE_PACE` (1 s) apart for the read quota. An endpoint beyond the cap, and a read that fails, each say so in their own row, and the *Hybrid key exchange already on* line states how many endpoints were sampled. The four numbers are constants, not variables; no log-based metric, sink or bucket is created; `roles/logging.viewer`, held since v19.1, is the only permission.

**Alternatives.** A third row per endpoint (rejected, against ADR-064's own wording: it counts one endpoint twice in the report's roll-up with nothing new to fix); a log-based metric or a Log Analytics query (rejected: the first is a write into every project, the second needs upgraded buckets, and neither is a settings read); the load-balancing metrics (no TLS label); reading every logging endpoint unbounded (rejected under ADR-063/065); paginating to a larger sample (rejected: the newest 1,000 requests show a legacy client that matters, and a second page doubles the cost for a decimal); a one-day window (rejected: a quiet endpoint needs the week, and the sample size, not the window, bounds the cost); alphabetical order under the cap (rejected: it is arbitrary and binds on whichever project is named last); a variable for the cap (rejected: nothing measured calls for tuning it, and the stability surface would grow).

**Consequences.** ADR-064's *reads no log* is amended: *Post-Quantum Key Exchange* reads one bounded page per sampled endpoint, nothing else does. The scope shard gains up to about 100 s when a hundred endpoints log the fields and nothing when none does — the common case, the fields being opt-in. The caveats of a cap are accepted and written here rather than hidden: for a stateless scan the blind spot beyond the hundred most exposed endpoints is permanent until the estate shrinks, the number is a time budget rather than evidence, and it is a constant. A sample is of the requests logged with the fields, so an endpoint whose URL map mixes logging and non-logging services is measured on the logging ones; SSL-proxy endpoints keep asking for the measurement, their logs carrying no protocol. The synthetic provider answers the read from a per-project draw (`tls_mix`), drawn last so earlier fixtures stand. The readers build their Logging client **in the reading thread, one per read** (v20.4.1): a discovery client rides on an `httplib2` transport, which is not thread-safe — v20.4.0 shared one client between the two readers, and on the canary two overlapping reads corrupted the process heap and aborted the worker (`Uncaught signal: 6`), whose task Cloud Tasks then retried; the rule Detection already followed (a client per parent read) is now the module's. The same release resolves a Certificate Manager certificate's place from the same inventory read — the proxy's `certificateMap` names the map, the map's `CertificateMapEntry` resources name their certificates (by project number) and hostnames — so a *Post-Quantum Signatures* row says *on proxy P via map M for host H*, *in map M, which no proxy serves* or *in no certificate map*, and a Compute certificate listed on a proxy that serves a map is reported as not served (the API ignores `sslCertificates` then); a reading of settings under ADR-064, recorded here because `CertificateMapEntry` joins `PQC_TYPES`.

**References.** RELEASE_NOTES.md › v20.4.0; docs/checks.md › Post-Quantum Key Exchange, Post-Quantum Signatures; ADR-064 (the two records; the third row this decision replaces); ADR-063 and ADR-065 (bounded organization-wide reads); `app/checks/pqc.py` (`SAMPLE_SIZE`, `SAMPLE_DAYS`, `SAMPLED_ENDPOINTS`, `SAMPLERS`, `SAMPLE_PACE`).

## ADR-067 — GKE health, backup coverage and support dates are read from the inventory and the cluster's own certificate; a bundled calendar is dated and never drives a status (v20.5.0)

**Status:** Accepted · **Since:** v20.5.0, 2026-12-30

**Context.** The roadmap's GKE slot asked for four things the existing GKE records did not say: the state GKE itself reports about a cluster and the expiry of its control-plane CA; whether a cluster has a restore point (Backup for GKE); the date a running minor leaves support (*GKE Supported Versions* says offered or not, never when); and which multi-replica workloads an upgrade may drain all at once. A probe on 2026-12-30 settled the sources: the cluster asset and the `clusters.list` refresh Upgrade Readiness already makes carry `status`, `conditions`, the node pools' state, the Backup for GKE agent flag and `masterAuth.clusterCaCertificate` (a base64 PEM, 30 years for clusters created since 2024, 5 for the older ones); Backup for GKE's plans and backups are Cloud Asset Inventory resources, searchable with their content (`cluster`, `backupSchedule`, `retentionPolicy`, `rpoRiskLevel` and its reason, a backup's `state` and times), so the optional `gkebackup.googleapis.com` API the roadmap allowed is not needed; Deployments, StatefulSets and PodDisruptionBudgets are indexed with their specs; and the end-of-support dates exist only on the official release-schedule page — a parsable table of best-effort dates, day-level near term, month- or quarter-level or TBD further out, which third-party mirrors contradict by months. No API carries them.

**Decision.** Four pieces, one principle: **read what the platform already states, and never invent an alarm.** *GKE Cluster Health* (new record) and *GKE Backup Coverage* (new record) are written by the same check function as Upgrade Readiness from the same cluster facts — health with no further call, coverage with one inventory read of the plans and backups joined to the clusters by the plan's `cluster` path (ID or number). Health reports a DEGRADED, ERROR or RUNNING_WITH_ERROR cluster or pool and every `StatusCondition` as GKE words them (Action Required for the codes that stop a cluster — the service agent deleted, the KMS key unusable, the CA expiring — Investigation for the rest), and the CA expiry from the certificate itself: Action Required within 90 days, Investigation within a year, nothing when the certificate is absent or unreadable. Coverage reports the agent off (Informational, the prerequisite), no active plan (Investigation: a stateless cluster may not need one and the tool cannot know), a plan without a schedule, a last backup that failed or none in seven days (Action Required), and Backup for GKE's own RPO rating and a retention under a week (Informational). *GKE Supported Versions* gains the end-of-support dates from a **bundled copy of the official table, stamped with the date it was taken** (`assets/gke_release_schedule.json`, refreshed by `tools/gke_schedule.py`): the dates are Informational context in every row and one line per running minor; they never change a status, because Google calls them best-effort and quarter-level dates are predictions; a test fails the suite when the copy is older than 120 days, so no release ships a stale calendar. *GKE Upgrade Readiness* gains the multi-replica Deployments and StatefulSets with no PodDisruptionBudget matching their pods, **one row per cluster** naming up to ten of them (Investigation); single-replica workloads and system namespaces are not judged.

**Alternatives.** The Backup for GKE API per project (rejected: a new role and a per-project loop for what the inventory already carries — ADR-063); fetching the release schedule at scan time (rejected: a documentation page as a runtime dependency; the bundled copy fails loudly when stale instead); third-party date mirrors (rejected: they contradict the official table); letting the dates drive a status (rejected: best-effort predictions are context, not evidence — the "offered or not" rule of v15 keeps the verdict); a row per workload without a budget (rejected: hundreds in the estates this matters for; the per-cluster row names the first ten and counts the rest); treating "no backup plan" as Informational (rejected: an unprotected stateful cluster is a serious gap and a stateless one costs the reader a glance) or Action Required (rejected: the tool cannot tell the two apart); separate check functions for the new records (rejected: they would list and refresh the same clusters again).

**Consequences.** Two new check names in Reliability & Resilience (a minor, ADR-051); no new role, API, variable or column; the scope shard makes one more inventory read (the plans and backups) and its budget listing grows by two Kubernetes types, both pure listings in the sense of ADR-065; the check function count is unchanged. Clusters created before 2024 will show a CA row within a year of their fifth birthday — the first the operator may hear of it. Organizations without Backup for GKE will see an Informational row per cluster (the agent) rather than an Investigation: the prerequisite is named before the gap, as *TLS fields not logged* precedes the TLS 1.3 share. The bundled schedule is a release-time chore enforced by a test, not a runtime risk; a redesign of the page breaks the tool, never a scan. The synthetic provider draws the health state, the CA life (a generated certificate), the backup posture and the workloads last, so earlier fixtures stand.

**References.** RELEASE_NOTES.md › v20.5.0; docs/checks.md › GKE Cluster Health, GKE Backup Coverage, GKE Supported Versions, GKE Upgrade Readiness; ADR-063 and ADR-065 (bounded organization-wide reads); ADR-064 and ADR-066 (a prerequisite row before the measurement it enables); `app/checks/gke_operations.py`, `app/checks/gke_backup.py`, `app/checks/gke_versions.py`, `tools/gke_schedule.py`.
