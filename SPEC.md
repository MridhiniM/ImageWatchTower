# Image Watchtower: Project Specification

**One line:** Image Watchtower finds every container image running in a Kubernetes cluster, keeps a software inventory (SBOM) of each one, re-checks those inventories every night against the latest vulnerability data, and alerts only on what changed.

**Repo name:** `ImageWatchTower` (GitHub). Use lowercase `image-watchtower` for Docker images, Artifact Registry, GCP resource names and labels. **Python package and CLI name:** `imgwatch`.
(There is an unrelated open-source tool called Watchtower that auto-updates containers. Say so in the README.)

---

## 1. Context for the coding agent

- The owner is a DevOps intern. This is the final, integrated project of a training roadmap, to be shown to their manager.
- Required chain: **GitHub → CI → Docker image → registry → Terraform → GCP → Kubernetes → deployment**.
- Roadmap skills to display: DevOps lifecycle, Git/GitHub, Linux, Python and Bash, GCP (IAM, regions/zones, compute, storage, VPC), Docker, Kubernetes, Terraform (HCL, state, modules), GitHub Actions, Jenkins.
- The owner is **confident** in Python, Docker and GitHub Actions. They are **still learning** Terraform, GCP and Kubernetes. Section 13 is therefore as important as the code.
- The owner pays for GCP personally. **Cost is a hard constraint** (section 9).
- The manager called it a "small project". Finish the core completely before touching any stretch item.

## 2. The problem

A CI scan answers "is this image safe *today*?" The image never changes after it is built, but the world's knowledge about it does: new CVEs are published daily. An image that passed on Monday can be known-vulnerable on Friday, with no commit, no build and no pipeline run to notice.

The useful insight that drives the design:

> An image digest is immutable, so its SBOM only has to be generated once. Only the vulnerability database changes. Re-checking an image means matching a stored SBOM against a newer database, with no need to pull the image again.

**Who would use it:** a small team or a homelab owner running a cluster without a commercial scanner, who wants to know "which of my running images got worse since yesterday, and what do I upgrade?"

### Honest positioning (put this in the README)

Commercial SCA products, **including Black Duck SCA, already do continuous vulnerability monitoring**, with much richer data, policy and licence analysis. This project does not compete with them. It is a small open-source implementation, built to understand the mechanism end to end and to practise running a real service. Never describe it as new, or as a replacement.

## 3. Scope

### Core (must be finished)
1. Discover running images through the Kubernetes API.
2. Generate one SBOM per image digest and platform with Syft.
3. Scan stored SBOMs with Grype every night.
4. Compare with the previous scan and record change events.
5. Send one grouped alert for changes that matter.
6. Read-only web dashboard, JSON API, health endpoints and Prometheus-format metrics.
7. CLI for one-off local use: `imgwatch scan nginx:1.21.6`.
8. CI with a security gate, CD to GKE with no stored cloud keys.
9. All GCP infrastructure in Terraform, created and destroyed with one command each.
10. A Jenkins pipeline that runs the same checks locally.

### Out of scope
User accounts, multi-cluster, automatic patching, licence analysis, a JavaScript front end, a service mesh, Helm, Argo CD, public internet exposure.

### Stretch (only after every core acceptance test passes; pick at most two)
- Sign images with cosign (keyless) and verify the signature before deploy.
- Prometheus and Grafana in the **local** cluster only.
- `terraform plan` posted as a pull request comment, using a separate read-only identity.
- Scheduled GitHub workflow that scales the node pool to zero if the cluster was left running.
- Open a GitHub issue per vulnerable image, and close it when resolved.
- Import of findings from Black Duck through its API. Only if the manager approves and provides access.

## 4. Architecture

```mermaid
flowchart LR
  Dev[Pull request] --> CI[GitHub Actions: lint, test, build, SBOM, gate]
  CI -->|merge to main| AR[(Artifact Registry)]
  AR -->|deploy by digest| K8s
  TF[Terraform] --> K8s
  subgraph K8s[GKE zonal cluster]
    Cron[Scanner CronJob] -->|list pods, read only| KAPI[Kubernetes API]
    Cron --> Syft[Syft: SBOM once per digest]
    Syft --> PG[(PostgreSQL)]
    Cron --> Grype[Grype: match SBOM to latest DB]
    Grype --> PG
    API[FastAPI API and dashboard] --> PG
    Apps[demo-apps: deliberately old images]
  end
  Cron -->|only what changed| Alert[Webhook alert]
```

### Components

| Component | Kubernetes object | Notes |
|---|---|---|
| `api` | Deployment (2 replicas) + ClusterIP Service | FastAPI, Jinja2 pages, no scanner tools in the image |
| `scanner` | CronJob, nightly | Python + Syft + Grype |
| `postgres` | StatefulSet (1 replica) + headless Service + PVC | `postgres:17-alpine`, not Cloud SQL, for cost |
| `migrate` | Job | `alembic upgrade head`, run before each rollout |
| `demo-apps` | separate namespace | 3 old public images to give real findings |

### Technology choices and reasons
Turn each row into a short ADR in `docs/adr/`.

| Choice | Why | Rejected |
|---|---|---|
| Python + FastAPI | On the roadmap; owner is confident in it | Go |
| Syft + Grype | Open source; Grype scans a saved SBOM directly | Trivy: also good, but does both jobs in one tool, which hides the SBOM/DB split this design teaches |
| GKE Standard, zonal | Exposes node pools and machine types; management fee covered by free tier | Autopilot (hides nodes); regional (free tier does not apply) |
| Postgres in the cluster | No extra bill; teaches StatefulSet, PVC and backup | Cloud SQL, which is the right choice for production; say so |
| Kustomize | Built into kubectl; base + overlays is easy to read | Helm |
| Port-forward access | No load balancer cost, no public attack surface | Ingress |

## 5. Core logic

### 5.1 Nightly run

```
run = start_run()
images = discover()                      # Kubernetes API + optional watchlist.yaml
update_grype_db()                        # fail the run if the DB is too old
for image in images:
    try:
        sbom   = get_sbom(image) or create_sbom(image)     # Syft, once per digest+platform
        result = grype(sbom)
        with transaction():
            events = compare(previous_success(image), result)
            save(scan, findings, events)
    except ScanError as e:
        save_failed_scan(image, e)       # never touches existing findings
notify(unsent_events())                  # one grouped message
finish_run(run)                          # non-zero exit if any image failed
```

### 5.2 Discovery
- List pods; read `status.containerStatuses[].imageID` and `initContainerStatuses[]`. Use `imageID`, not `spec.image`, because a tag can move and only the digest says what is really running.
- Resolve the owner (Pod → ReplicaSet → Deployment) so alerts name something a person recognises.
- Read the platform from the node: `status.nodeInfo.operatingSystem/architecture`.
- Namespaces to include are configurable. Default: `demo-apps,imgwatch`.
- `watchlist.yaml` can list extra images that are not in the cluster.
- If `imageID` has no pullable repository digest, record it as `unresolvable` and show it. Do not guess or crash.

**Image identity and digests (verified in M1).** For a multi-platform tag, Syft reports two digests: `source.metadata.repoDigests` holds `repo@<index digest>` (the manifest list the tag points to), and `source.metadata.manifestDigest` is the platform-specific manifest inside that index (checked against the Docker Hub registry API for `nginx:1.21.6`). An image's **identity is the platform manifest digest** plus repository and platform, because that is what was actually scanned. The index digest and any repo digests are stored separately in `image_digests` for lookup: Kubernetes' `imageID` usually carries the digest that was pulled (the index digest for a tag), so M4 looks up `(digest, node platform)` and can match either kind. Repositories are normalised before storing or matching: `index.docker.io` and `registry-1.docker.io` become `docker.io`, and single-name Docker Hub images get `library/`.

### 5.3 Change events

A finding is identified by `(image, vulnerability id, package name, package version, package type)`.

| Event | Condition |
|---|---|
| `BASELINE` | First successful scan of this image. One summary, not hundreds of alerts |
| `NEW` | In this scan, not in the previous successful one |
| `RESOLVED` | In the previous scan, not in this one |
| `FIX_AVAILABLE` | Known finding; fix state changed to fixed |
| `SEVERITY_CHANGED` | Known finding; severity differs |
| `KEV_ADDED` | Known finding; now listed as known-exploited |

**Attribution matters.** Each scan stores the Syft version, Grype version and DB build time. If the Grype version **or the Syft version** differs from the previous successful scan, tag the event `cause=scanner_changed`; otherwise `cause=database_changed`. A new Syft version produces a new SBOM, which can add or remove packages, so it counts as a scanner change. Without this, upgrading the scanner looks like a wave of new vulnerabilities.

`BASELINE` is one event per image (no finding), holding summary counts. The first scan stores its findings but creates no per-finding `NEW` events. A finding that reappears after being `RESOLVED` reopens the same row and gets a `NEW` event. If one scan reports the same finding identity twice (for example the same jar at two paths), the copies are merged before saving: highest severity, known-exploited if any copy is, highest EPSS and risk, `fixed` if any copy is fixed, union of fix versions.

A finding that disappears because a workload moved to a new image is not `RESOLVED`. The old image simply becomes inactive. Show the difference between the old and new image on the dashboard.

### 5.4 What triggers an alert
A finding **meets the alert rule** when it is known-exploited, **or** Critical, **or** High with a fix available.

- `NEW`, `KEV_ADDED` and `FIX_AVAILABLE`: alert when the finding meets the rule.
- `SEVERITY_CHANGED`: alert only when the finding meets the rule now **and did not before** (for example Unknown → Critical, or Medium → High with a fix). A change that leaves it meeting the rule (Critical → High with a fix), and any downgrade, does not alert.
- `BASELINE`: one summary line per image in the grouped message, never one line per finding.
- `RESOLVED`: dashboard only.

Everything else is visible on the dashboard only. Put the rule in one pure function, with table-driven tests.

Example message:

```
Image Watchtower: 2 new issues in 1 running image
demo-apps/storefront  nginx@sha256:ab12...
  CRITICAL  CVE-XXXX-NNNN  openssl 3.0.1 -> fixed in 3.0.9   (known exploited)
  HIGH      CVE-XXXX-NNNN  zlib 1.2.11  -> fixed in 1.2.13
Cause: vulnerability database update. The image has not changed.
```

Notifiers: `stdout` (default) and `webhook` (Slack-compatible JSON). Mark events as sent only after success, so a failed send is retried next run. Unsent events are claimed with `SELECT … FOR UPDATE SKIP LOCKED` and marked in the same transaction after a 2xx, so overlapping runs cannot both send them. Delivery is **at-least-once**: if the send succeeds but the database fails before the commit, the next run sends again.

### 5.5 Failure rules
Each needs a test.
- A failed scan never marks findings as resolved.
- One bad image never stops the others.
- An outdated vulnerability DB fails loudly. "No new findings" from old data is a false all-clear.
- Re-running the same scan creates no duplicate findings, events or alerts.
- Every subprocess call has a timeout and passes arguments as a list, never `shell=True`. Image names are untrusted input.
- The dashboard shows "last successful scan" prominently and warns after 26 hours.

## 6. Data model

- `images`: id, repository, digest (platform manifest), platform, first_seen, last_seen. Unique (repository, digest, platform).
- `image_digests`: id, image_id, repository, digest, kind (`index` | `manifest`), first_seen. Unique (image_id, digest). Index (digest). Lookup only; see 5.2.
- `workloads`: id, image_id, namespace, owner_kind, owner_name, container, tag_ref, first_seen, last_seen, active.
- `sboms`: id, image_id, syft_version, package_count, document (JSONB), created_at. Unique (image_id, syft_version).
- `runs`: id, started_at, finished_at, status (`running` | `succeeded` | `failed` | `abandoned`), images_total, images_failed, exit_code. A run still `running` when the next one starts is marked `abandoned`.
- `scans`: id, run_id, image (repository, platform as asked), image_id (null if the scan failed before an image was known), sbom_id, sbom_reused (bool), syft_version, grype_version, db_built_at, db_source (`live` | `frozen-demo`), status, error, simulated (bool), timestamps.
- `findings`: id, image_id, vuln_id, package_name, package_version, package_type, severity, fix_state, fix_versions, epss, known_exploited, risk, first_scan_id, last_scan_id, resolved_at. Unique (image_id, vuln_id, package_name, package_version, package_type).
- `events`: id, scan_id, image_id, finding_id (null for `BASELINE`), type, cause, old_value, new_value, alert (bool, set by the policy when created), created_at, notified_at.

Use SQLAlchemy 2 and Alembic. Index `findings(image_id, resolved_at)` and `events(notified_at)`. Each image's compare and save is one transaction: it is written completely or not at all.

## 7. Interfaces

**CLI:** `imgwatch scan IMAGE` (no database needed, prints a table), `imgwatch discover`, `imgwatch run`, `imgwatch diff IMAGE`, `imgwatch db-status`.

**Exit codes.** 0 success; 1 `scan --fail-on` reached; 2 usage or configuration error; 3 at least one image failed to scan; 4 vulnerability DB outdated or not updatable; 5 state database (Postgres) unavailable; 6 results saved but the alert could not be sent (retried next run). When several happen in one run, the most fundamental wins: **2 > 5 > 4 > 3 > 6 > 0**. A broken state database means nothing recorded can be trusted; an outdated vulnerability DB means no result can be trusted; a failed image means data is missing; a failed alert is already queued for retry.

**API:** `GET /api/images`, `/api/images/{id}`, `/api/images/{id}/findings?severity=&fixable=`, `/api/images/{id}/sbom`, `/api/events?since=`, `/api/runs`. Plus `/healthz` (process only), `/readyz` (checks the database), `/metrics`.

**API database access:** the API connects as `imgwatch_api`, a login in the NOLOGIN role `imgwatch_reader` (SELECT only, `default_transaction_read_only=on`). The role is created by a migration (safe to repeat, since roles are server-wide); `imgwatch db-init` creates the login from a secret.

**Metrics:** `imgwatch_last_success_timestamp_seconds`, `imgwatch_images_active` (until workloads exist in M4: images scanned successfully in the latest completed run), `imgwatch_findings_open{severity}`, `imgwatch_scan_failures`, `imgwatch_vulnerability_db_age_seconds`. The scanner is short-lived and cannot be scraped, so the API computes these from Postgres.

**Dashboard (server-rendered, no JS framework):**
1. *Overview:* last successful scan, DB age, open findings by severity, "what changed since yesterday".
2. *Image detail:* workloads using it, findings sorted by risk, first-seen date, fix version, event timeline.
3. *Runs:* history and errors.

"What changed" is the main thing on the page. Totals are secondary.

## 8. Repository layout

```
ImageWatchTower/
├── CLAUDE.md  README.md  SPEC.md  Makefile
├── src/imgwatch/        cli.py config.py discovery.py sbom.py scanner.py
│                        compare.py policy.py notify.py models.py proc.py
│                        store.py runner.py api/ (queries.py, templates/, static/)
├── migrations/
├── tests/               unit/ integration/ fixtures/
├── docker/Dockerfile    multi-stage, targets: api, scanner
├── deploy/base/  deploy/overlays/{kind,gke}/
├── infra/
│   ├── foundation/      long-lived, nearly free
│   ├── cluster/         created and destroyed per session
│   └── modules/{network,gke}/
├── security/exceptions.yaml
├── scripts/             bootstrap.sh kind-up.sh deploy.sh backup.sh restore.sh fresh-clone-check.sh
│                        leftovers.sh smoke-test.sh freeze-db.sh
├── jenkins/             compose.yaml Dockerfile casc.yaml plugins.txt
├── Jenkinsfile
├── .github/workflows/   ci.yaml release.yaml deploy.yaml
└── docs/                adr/ runbook.md learning-log.md demo.md cost.md
```

All pipeline logic lives in `make` targets and scripts. GitHub Actions and Jenkins only call them. Bash scripts use `set -euo pipefail` and pass `shellcheck`.

## 9. Cost rules (hard constraints)

1. Do nearly all development on **kind** (Kubernetes inside Docker, free). Use GKE only for milestones M6 and M7, the rehearsal and the demo.
2. **Zonal** cluster, one node, `e2-standard-2`, **Spot** by default. Variable `use_spot=false` for demo day, so the node cannot be reclaimed mid-demo.
3. 40 GB `pd-standard` boot disk. Never accept the default disk size.
4. **Forbidden without the owner's written yes in chat:** LoadBalancer Services, Ingress, Cloud NAT, Cloud SQL, regional clusters, static IPs, GPUs, a second node.
5. Managed Prometheus off; system monitoring only.
6. Artifact Registry cleanup policy: keep the 5 most recent versions.
7. Region `us-central1`; the registry goes in the same region.
8. Every session ends with `make down`, then `make leftovers`.

**Estimate** (us-central1 list prices checked December 2026; recheck in the GCP calculator):

| Item | Rate |
|---|---|
| GKE management | $0.10/h, offset by a $74.40 monthly credit per billing account (zonal or Autopilot only) |
| `e2-standard-2` | about $0.067/h on demand, roughly $0.03/h Spot |
| External IPv4 on the node | $0.005/h on demand, $0.0025/h Spot |
| Disks, registry, state bucket | cents at this size |

So about **$0.04/h on Spot or $0.08/h on demand**. Forty hours of use is roughly **$2 to $3**. Left on for a month by accident, it is roughly $25 to $55.

A GCP budget **sends alerts; it does not stop spending**. Create a small one (for example $10, alerts at 50/90/100%) before anything else, and state this limit in `docs/cost.md`.

## 10. Infrastructure (Terraform)

Two root configurations with separate state, so the cluster can be destroyed without losing the registry or identities.

**`scripts/bootstrap.sh`** (run once by the owner): creates the versioned, private GCS state bucket. Terraform cannot store state in a bucket it has not created yet, so this step stays outside it.

**`infra/foundation`:** required APIs, budget, Artifact Registry with cleanup policy, Workload Identity Federation pool and provider for GitHub, service accounts:

| Identity | Access | Used by |
|---|---|---|
| `gha-publisher` | write to this one Artifact Registry repo | `release.yaml` on `main` |
| `gha-deployer` | `roles/container.developer` | `deploy.yaml` |
| `gke-nodes` | minimal node role + registry read | node pool, instead of the default Compute account |
| `imgwatch-scanner` (Kubernetes SA) | registry read | scanner pod, via Workload Identity Federation for GKE |

The GitHub provider **must** have an attribute condition limiting it to this repository's numeric ID and the `main` ref. Without one, other repositories could attempt to use it. No service account keys are created anywhere.

**`infra/cluster`:** VPC, subnet with secondary ranges for pods and services, zonal GKE cluster, one separately managed node pool, Dataplane V2 (enforces NetworkPolicy), DNS-based control plane endpoint so GitHub runners connect using IAM instead of an IP allowlist.

Terraform rules: pin Terraform and providers, commit `.terraform.lock.hcl`, every variable has a type and description, validate risky ones, label everything `project=image-watchtower`, no secrets in state, `terraform fmt`, `validate` and `tflint` in CI.

## 11. Kubernetes requirements

- Namespaces: `imgwatch`, `demo-apps`.
- App and scanner containers: non-root, read-only root filesystem (with `emptyDir` for `/tmp`), all capabilities dropped, `RuntimeDefault` seccomp, requests and memory limits set. Enforce Pod Security `restricted` on `imgwatch`; make Postgres comply too.
- Scanner RBAC: only `get`/`list` on pods, nodes and replicasets. **No access to secrets.** The API's service account has no Kubernetes permissions and does not mount a token.
- CronJob: `concurrencyPolicy: Forbid`, `startingDeadlineSeconds`, `activeDeadlineSeconds`, `backoffLimit: 1`, history limits. PVC for the Grype DB cache.
- API: liveness on `/healthz`, readiness on `/readyz`, `maxUnavailable: 0`.
- NetworkPolicy: default-deny ingress in both namespaces; only `api`, `scanner` and `migrate` may reach Postgres.
- Database password generated by a script into a Kubernetes Secret, never committed. Explain in an ADR that Secrets are base64-encoded, not a full secrets manager.
- Deploy **by digest**, never by tag.

`demo-apps` runs `nginx:1.21.6`, `redis:6.2.6` and `python:3.9.10-slim` (with a sleep command), ClusterIP only. Label them clearly as deliberately outdated.

## 12. Pipelines

**`ci.yaml`** (pull requests, no cloud access)
1. `ruff`, type check, `shellcheck`, `hadolint`, `actionlint`
2. Unit tests, then integration tests with a Postgres service container
3. `terraform fmt -check`, `validate`, `tflint`; `kustomize build | kubeconform`
4. Build both images; create SBOMs; **security gate**: fail on Critical findings that have a fix
5. Start kind, deploy, run `smoke-test.sh`

**Gate exceptions:** `security/exceptions.yaml` needs `id`, `reason`, `owner`, `expires`. A script turns it into Grype ignore rules and fails CI when an entry has expired.

**`release.yaml`** (push to `main`): log in with Workload Identity Federation, build `linux/amd64`, push tagged with the commit SHA, attach SBOMs as artifacts, output digests.

**`deploy.yaml`** (after release, or manual): if the cluster does not exist, finish successfully with the notice "cluster is down, skipping". Otherwise set digests, run migrations, apply, wait for rollout, smoke test, and `kubectl rollout undo` on failure. Protected by a GitHub Environment and a concurrency group.

**Pipeline security:** pin every action to a full commit SHA with a version comment; default `permissions: contents: read`, widened per job; Dependabot for actions, pip and Docker. Real-world reason for the ADR: in March 2026 attackers moved nearly all version tags of `aquasecurity/trivy-action` to malicious commits (CVE-2026-33634). Workflows pinned to a safe SHA were protected. Install Syft and Grype from release archives and verify checksums.

**Jenkins:** a local controller in Docker, configured as code. The `Jenkinsfile` runs lint, test, build and gate through the same `make` targets, archives the SBOM and publishes test results. It holds no cloud credentials and never deploys. Write `docs/adr/jenkins-vs-github-actions.md` from the real experience of doing both. Mounting the Docker socket gives Jenkins root-equivalent access to the host: bind it to `127.0.0.1` and document this.

## 13. Learning checkpoints

The owner must be able to explain all of it. At the end of each Terraform, GCP or Kubernetes milestone the agent must **stop**, explain what was built in plain language, ask the questions below, and wait. The owner writes the answers in `docs/learning-log.md` **in their own words**; the agent corrects mistakes but does not write the answers.

**Terraform and GCP**
- What is in the state file, and what breaks if two people apply at once?
- Why two root configurations? What would `destroy` remove if there were one?
- How does GitHub get into GCP without a key? Trace the token step by step.
- Region vs zone: what happens to this cluster if its zone fails?

*Break it:* change a label in the GCP console, run `terraform plan`, explain the drift, fix it.

**Kubernetes**
- Deployment vs StatefulSet vs Job vs CronJob: why is each used here?
- What is the difference between liveness and readiness failing?
- Tag vs digest: what can go wrong with `:latest`?
- What could an attacker do with the scanner's service account?

*Break it:* delete an API pod; stop Postgres and watch readiness; deploy a bad digest and watch the rollout protect the old version; set a memory limit too low and find `OOMKilled`.

The owner runs every `terraform apply` and `destroy` and types the first `kubectl` commands themselves.

## 14. Milestones

Work on one at a time, each as its own pull request. Core is planned for about five focused days; adjust to the real deadline.

| # | Deliver | Done when |
|---|---|---|
| **M0** | Repo, tooling, Makefile, `freeze-db.sh` | `make check` passes; a vulnerability DB snapshot is saved (section 15) |
| **M1** | `imgwatch scan IMAGE` | Real findings printed for `nginx:1.21.6` |
| **M2** | Database, compare, policy, notifier | All section 5.5 tests pass |
| **M3** | API, dashboard, Dockerfile | `docker compose up` shows real results |
| **M4** | Kubernetes on kind | CronJob discovers `demo-apps` itself; smoke test passes |
| **M5** | CI, Jenkins | A PR that adds a known-vulnerable dependency is blocked |
| **M6** | Terraform foundation and cluster | `make up` then `make down` leaves nothing behind |
| **M7** | Release and deploy | A merged change to `main` reaches GKE with no manual step |
| **M8** | Docs, rehearsal | A stranger can follow the README; demo rehearsed twice |

**If time runs short, cut in this order:** Runs page → `FIX_AVAILABLE`/`SEVERITY_CHANGED` events → watchlist → Jenkins reduced to lint, test and build. Never cut: the compare logic, the gate, Terraform destroy, or the learning log.

### Final acceptance test
From a clean clone, with cloud prerequisites done:
1. `make up` creates the cluster, `make deploy` deploys, the smoke test passes.
2. A manual CronJob run finds all three demo images with no list given to it.
3. A second run straight after produces zero events and zero alerts.
4. Killing Postgres mid-run loses no findings and resolves none falsely.
5. `git grep` and a secret scanner find no credentials; no service account keys exist in GCP.
6. `make down && make leftovers` reports no cluster, VM, disk, IP or load balancer.

## 15. Demo (10 minutes)

**The "Friday" problem:** the demo must show an unchanged image becoming vulnerable, on cue, with real data. Solution: **save a copy of the Grype database at the start of the project**, then compare it with the current one on demo day.

```bash
# freeze-db.sh: run as early as possible, ideally weeks before the demo
GRYPE_DB_CACHE_DIR="$PWD/.frozen-db" grype db update
GRYPE_DB_CACHE_DIR="$PWD/.frozen-db" grype db status
```

For the "Monday" scan, use the frozen directory with `GRYPE_DB_AUTO_UPDATE=false` and `GRYPE_DB_VALIDATE_AGE=false`. For "Friday", use the normal cache. Same image, same SBOM, same Grype version, so every difference comes from the database. Git-ignore the folder and keep a backup copy.

**The frozen DB is only readable by the Grype that created it.** A newer Grype can require a newer DB schema and refuse the old file. So the Grype version pinned when the DB is frozen stays pinned until demo day, and the backup archive (`make frozen-db-archive`) includes the exact Grype binary next to the DB. Relaxing the age check is allowed **only** in this demo path.

**Reading the frozen DB (built in M2).** Normal scans refuse any DB directory inside `.frozen-db` (M1 guard). The demo-only option `--frozen-db PATH` (on `scan` and `run`) requires a `FROZEN.txt` and refuses to run if the current Grype binary's SHA-256 differs from the one recorded there. It is the only code path that sets `GRYPE_DB_AUTO_UPDATE=false` and `GRYPE_DB_VALIDATE_AGE=false`. It prints a clear "FROZEN DEMO DATABASE, built <date>" banner in CLI output, and scans made with it are stored with `db_source=frozen-demo` and labelled in the dashboard. A frozen scan is refused for an image that already has a live scan, so the timeline never runs backwards.

**Demo database.** Demo runs use a separate Postgres database, `imgwatch_demo`, with a digest-pinned `demo/watchlist.yaml`, so the "Friday" scan reuses the stored SBOM. `make demo-reset` drops and recreates only that database (the name is fixed in the script, not taken from a variable), so the demo can be rehearsed repeatedly.

*Fallback* if the two databases show no interesting change: run the baseline with a Grype ignore rule hiding one real CVE, then remove the rule. Store it as `simulated=true`, show a badge on the dashboard, and **say out loud that it is simulated**.

| Min | Show |
|---|---|
| 0–1 | The problem: "This image passed on Monday. Nobody changed it." |
| 1–3 | Dashboard with the frozen-DB baseline, then run a scan with today's DB. The alert arrives |
| 3–5 | Open a PR with a vulnerable dependency; the gate blocks it and names the fix |
| 5–7 | Merge a small visible change; watch it build, push and roll out to GKE |
| 7–8 | Terraform: two states, no keys, `plan` shows no drift |
| 8–9 | Break something: delete a pod or deploy a bad digest, and show recovery |
| 9–10 | Cost, limits, what would change for production |

Create the cluster an hour ahead with `use_spot=false`, trigger one full deploy as a warm-up, and record a backup video.

**Likely questions to prepare**
- *Why not just use Black Duck?* For real use, you should. This was built to understand how it works underneath.
- *What about false positives?* Matching is by package and version. It does not know whether the vulnerable code is reachable.
- *Can it miss things?* Yes: anything Syft cannot identify, such as statically linked or vendored code.
- *What would production need?* Regional cluster, managed Postgres, authentication, a secrets manager, private nodes, alert routing, tested restore.
- *What did AI write?* Answer truthfully, then explain any file they pick.

## 16. Known traps

- **`terraform destroy` can leave disks behind.** PVC disks are created by Kubernetes, not Terraform. `make down` must back up Postgres, delete the workloads and PVCs, wait for the disks to go, then destroy. `leftovers.sh` checks.
- **`deletion_protection`** defaults to true on the GKE cluster resource. Set it to false here or destroy fails.
- **kind and digests.** Images added with `kind load` have no pullable registry digest. Use a local registry container. Inside pods, `localhost:5001` is not reachable, so support a rewrite setting such as `localhost:5001=kind-registry:5000`, and allow plain HTTP for that registry only.
- **Apple Silicon.** Local builds are arm64; the GKE node is amd64. Build `linux/amd64` for release, and always scan the platform the node really runs.
- **Private registry access for Syft.** In GKE, get a short-lived token from the metadata server and pass `SYFT_REGISTRY_AUTH_AUTHORITY`, `SYFT_REGISTRY_AUTH_USERNAME=oauth2accesstoken` and `SYFT_REGISTRY_AUTH_PASSWORD`. Never log it, and never send it to another registry.
- **Grype freshness.** By default Grype rejects a database older than 5 days. Keep that on. Also set `GRYPE_DB_REQUIRE_UPDATE_CHECK=true` in the CronJob, because by default a failed update check does not fail the scan.
- **Grype memory and disk.** The database is large. Measure real use before setting limits.
- **Docker Hub rate limits.** Generating each SBOM only once helps. Handle HTTP 429 with backoff.
- **Postgres volume.** Set `PGDATA` to a subdirectory of the mount; an ext4 disk root contains `lost+found` and initialisation fails.
- **Jobs are immutable.** Delete and recreate the `migrate` Job on each deploy.
- **Scanner JSON changes between versions.** Pin versions, save real output as test fixtures first, and write the parser against those.
- **Postgres under Pod Security `restricted`.** `postgres:17-alpine` expects to start as root. Run it as UID/GID 70 (the alpine image's `postgres` user) with `fsGroup: 70`, combined with the `PGDATA` subdirectory above.
- **KEV and EPSS fields are an assumption until proven.** `KEV_ADDED` and the alert rule rely on Grype reporting known-exploited status and EPSS. Confirm the exact fields in real fixtures before writing code that depends on them.
- **The GKE node has a public IP.** Without Cloud NAT (forbidden for cost), the node needs an external IPv4 address to pull public images. Acceptable here; record it in the security ADR and in "what production would need" (private nodes + NAT).
- **kind on Apple Silicon is arm64; GKE is amd64.** Local findings for the same tag can differ from GKE findings because the platforms differ. This is expected, not a bug.

### Versions seen on 24 December 2026
Starting points; confirm before pinning. Syft 1.58.0, Grype 0.124.0, Terraform 1.17.3, Google provider 8.12.0, kind 0.33.0, `actions/checkout` 7.0.1, `google-github-actions/auth` 3.1.0, `get-gke-credentials` 3.0.0. The Google provider and actions have had major releases, so **read current docs rather than relying on remembered syntax**.

## 17. README must contain
Problem in three sentences; screenshot; architecture diagram; quick start on kind that costs nothing; table mapping each roadmap skill to a file in the repo; cost; security decisions; limitations; honest positioning; how AI was used.
