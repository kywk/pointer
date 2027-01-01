# Deploy and verify Pointer

English | [繁體中文](README.zh-TW.md)

Use local Docker Compose (tested with Engine 29.8.2 and Compose 5.5.0). The build stage must be able to download public images and npm and Go modules. Both images share one VERSION that is never reused. The build environment is Go 1.27.5 and Node 24.24.0. The lock files decide the exact versions of Vue 3.5 and Vite 8. The database uses PostgreSQL 17.12 (Alpine 3.25) and Flyway 13.15.0.

## Manual release and local CI

**A production release is not possible yet.** First obtain passing evidence and approval for one candidate according to the [release checklist](../docs/requirements/release.md) (in Chinese). The entries below use Python 3.11+, local Docker Compose and the existing YAML. They do not schedule or release anything automatically.

### Checks without containers

Run this at the root of an [isolated copy](../docs/en/guides/local-development.md). First point `TMPDIR` to the absolute path of a confirmed, dedicated work area. You need OpenSSL and a Compose version that supports `!reset`. The tests start a short-lived HTTPS service on the local loopback address, create synthetic certificates and remove them automatically. They parse the four topologies with an invalid Docker socket and pass release parameters only to stand-ins.

```bash
bash -n deploy/check.sh && sh -n deploy/backup.sh && sh -n deploy/roles.sh &&
  sh -n deploy/postgres-bootstrap.sh &&
  TMPDIR="${TMPDIR:?Set the test directory first}" python3 -B deploy/tests/release.py
```

For full acceptance, see [Rerun the acceptance tests](#rerun-the-acceptance-tests), which builds images and starts containers.

### Settings and preflight

Let the managed environment inject exported variables as in [.env.example](.env.example). Use a clean Bash (clear COMPOSE_* and do not load .env), and do not turn on command tracing. The scripts ignore `.env` and `COMPOSE_*`. Check first that the Docker context points to the local machine. The project name is fixed and exclusive. Upgrades keep the original name, database and Worker topology. The example uses an external database and a combined Worker.

- `VERSION` is a unique image tag. Do not reuse the sample value. `PUBLIC_ORIGIN` is the HTTPS origin without a path or trailing slash. Fill in all three OIDC fields or leave all empty.
- `MASTER_KEY` is the standard Base64 of 32 random bytes. Generate it only at the first installation and store it separately. State `PGHOST`, `PGPORT`, `PGDATABASE` and `PGSSLMODE` explicitly. The three sets of accounts and passwords must differ. Accounts use lowercase letters, digits, underscores or hyphens and start with a lowercase letter or underscore.
- For an external database, first [separate the accounts](#separate-database-accounts). Use a DNS name (db is reserved for the bundled database) and `verify-full`. Confirm in an isolated environment that Go, Flyway, backup and restore tools all trust the issuer. A private CA needs its own trust chain. For the bundled database, use `bundled`, set db, 5432 and disable, and prepare `PGDATA_DIR`.
- `TLS_DIR` holds site.crt and an unencrypted site.key. The SAN must cover the host of PUBLIC_ORIGIN, and neither file may be a symbolic link. Give the private key mode 600 or 400 and confirm that the container can read it. `BACKUP_DIR` uses dedicated storage on another machine. Create the mount directories in advance, as absolute paths that do not contain each other and have no symbolic links.

```bash
project=pointer
options=(--project "$project" --database external)
files=(-f deploy/compose.yaml)
# For an external database with a private CA, export PG_CA_FILE and enable the next line
# files+=(-f deploy/private-ca.yaml)
# For the bundled database, replace external above with bundled and enable the next line
# files+=(-f deploy/postgres.yaml)
# Enable the next two lines only for a separate Worker
# options+=(--split)
# files+=(-f deploy/split.yaml)
pointer_compose() {
  docker compose --env-file /dev/null -p "$project" "${files[@]}" "$@"
}
python3 -B deploy/release.py check "${options[@]}"
```

The preflight checks the three sets of credentials, the separation of mount directories, the backup times (HH:MM separated by commas) and that retention is a positive whole number of days. It verifies in memory that the private key matches the given certificate, its validity and host name, and runs `compose config --quiet`. It connects to no service and builds no image. Actual CA trust, disks and access to the mounts still need to be verified in the deployment environment.

### Build and submit for approval

On a trusted build machine, use clean source of the same version, the same platform as the deployment and a separate unique VERSION. The steps below need no production secrets.

```bash
set -euo pipefail
: "${VERSION:?Export the candidate version first}"
docker build --build-arg VERSION="$VERSION" -t "pointer-server:$VERSION" services/server
docker build --build-arg VERSION="$VERSION" -t "pointer-web:$VERSION" apps/web
python3 -B deploy/release.py manifest
```

Keep the JSON output, the Git revision, the platform and the scan and acceptance records. `sha256` in the JSON covers the two tags and local image IDs, the four Compose files, the deployment, backup and account scripts and the whole db/migrations directory. Keep that directory clean, with only the migrations under version control. The approval record also lists the host, project, database, Worker topology and the version of the managed settings. The digest does not contain environment settings and cannot prove who approved. Restrict the right to manage Docker, and allow no parallel release, retagging or file change between the check and the start.

### Offline transport

Run these commands in an isolated build copy with a clean checkout, a unique VERSION and an empty destination. On the target, independently provide tools, deployment files and migrations of the same revision, and obtain the digest of index.json through a managed channel. Transfer the directory read-only. On an empty Docker host use load, and after preloading use check. Only Docker storage that keeps the original digest references is accepted. If they cannot be resolved, stop, preload by the original digest from a managed mirror and then run check. Never use tags instead. The package contains no approval. SBOM and risk decisions are bound separately.

```bash
python3 -B deploy/offline.py export "$BUNDLE" --revision "$(git rev-parse HEAD)" --platform linux/arm64
python3 -B deploy/offline.py load "$BUNDLE" --sha256 "$INDEX_SHA" --platform linux/arm64
python3 -B deploy/offline.py check "$BUNDLE" --sha256 "$INDEX_SHA" --platform linux/arm64
python3 -B deploy/release.py compare --manifest "$BUNDLE/manifest.json"
```

### Managed entry

Production releases and rollbacks may only use the [managed host entry](trust/README.md). The manual steps below are for isolated diagnosis and show the commands that the managed process uses internally. Running apply directly verifies no signature and holds no host lock, so it is forbidden for production releases. For trials and supporting evidence, see the [acceptance matrix](../docs/guides/security-acceptance.md) (in Chinese).

### After approval

1. On the deployment side, first load the two accepted images and the dependent images that Compose pins by digest. With the same version of the program, run `python3 -B deploy/release.py manifest` and compare it with the approved JSON. Finish the preflight before downtime. Keep the images, approval record, settings, master key and migrations of the previous version.
2. For an upgrade, first block traffic and external writes, and stop web, api and a separate worker with the old settings. Wait for any scheduled backup to end, run `pointer_compose exec -T backup /bin/sh /backup.sh now`, confirm its success, the copy on another machine and the checksum file, and stop backup. Test the restore as in the [recovery guide](../docs/en/guides/backup-and-recovery.md), have the DBA check the [accounts of the old database](#separate-database-accounts), and then upgrade to V32. First installations use an empty database.
3. Switch to the approved settings. From the protected approval record, independently enter `APPROVED_VERSION` and `APPROVED_SHA256` (the sha256 field of the JSON, 64 lowercase hexadecimal digits). Old commands that only give the version will fail. Never use a value computed on the deployment side in place of the approved one. Run the commands below, stop at the first failure and keep traffic closed.

```bash
python3 -B deploy/release.py apply "${options[@]}" --approved-version "${APPROVED_VERSION:?}" \
  --approved-sha256 "${APPROVED_SHA256:?}" &&
  pointer_compose ps -a &&
  python3 -B deploy/verify.py --origin "$PUBLIC_ORIGIN" --approved-version "$APPROVED_VERSION"
```

Run the probe from an administration machine that reaches the target directly, and add `--ca-file /path/to/ca.pem` for a private CA. If the entry still points to the old site, first resolve the same DNS name to the new site on the administration machine. First installations complete the [first sign-in](#first-sign-in) first. Confirm that migrate exited successfully (V32), that both endpoints return 200 and ready, and that the version in status and on the website equals the approved one. Then check sign-in, the Worker heartbeat, source updates, backup records and the notification queue before you open traffic again. Compose waits at most 180 seconds, and a timeout does not mean that the migration has stopped.

**Recover from a failure**: first look at `pointer_compose logs --tail 100 migrate api web backup`, and at worker if it is separate. Confirm that the migration has stopped and prevent old and new programs from writing at the same time. Only if the data is confirmed to be compatible with the old version and the migrations are unchanged can you repeat the steps above with the old settings, images, approved version and matching digest. In all other cases keep the original database, follow [Restore from a backup](#restore-from-a-backup) with the files of the old version into a new empty database, run migrate and recover, replace the start step there with the apply above, and check pending notifications and data after the interruption before switching traffic. Never downgrade the schema directly or clear the original data directory.

## Open deployment improvements

Assign responsibility and check evidence according to the [security rollout list](../docs/guides/security-rollout.md) (in Chinese).

Set priorities according to the [development handoff](../docs/tracking/handoff/handoff.md), and record progress only in the [release checklist](../docs/requirements/release.md#發布條件與證據) (both in Chinese). A release requires R01–R11 to pass for one candidate and to be approved.

**Limits of verification**: for this release entry, only script syntax, synthetic settings, static Compose parsing, command stand-ins and synthetic local HTTPS were tested. No image was built, no container started and nothing deployed. Go, the database, OpenAPI, the browser, live health probes and the live acceptance below were not run again. Figures of older versions are only for comparison.

### P0: before a production release

| Risk | Acceptance condition |
| --- | --- |
| **Load and delivery delay**: the host of [T15](../docs/tracking/devlog/tasks.md#t15) was disturbed. The P95 of lists and the home page was 3.177 and 4.613 seconds, and the first delivery for a thousand services took 70.1 seconds. | Follow the [reference load](../docs/requirements/release.md#可重現的參考負載). After confirming that the host is 80% idle, simulate 50 concurrent users for 30 minutes from a separate load machine. Record errors and check the set of matches. The P95 of lists and the home page must be ≤ 2 and ≤ 3 seconds, matching ≤ 5 minutes and the first actual delivery ≤ 60 seconds. Also find out why loading a thousand SBOMs rose from 353 to 1,437 seconds. |
| **Image vulnerabilities and accounts with too many rights**: 36 high and 1 critical item of T14 have no decision yet. Using Compose directly with an external database still requires a manual check that the passwords differ. | [Scan the candidate images again](#scan-images-before-deployment), and fix and recheck each item or keep a risk decision. Verify that the three sets of credentials differ as in [Separate database accounts](#separate-database-accounts), and keep evidence that the application account cannot change audit entries and the backup account cannot write business data. |
| **Upgrade downtime and data recovery**: the table lock of V15 and the [recalculation that follows](#upgrade-from-v15-to-v22) may exceed the maintenance window, and small restores do not predict production scale. | Measure WAL, peak disk use and downtime with a copy at production scale, confirm that capacity and the window are sufficient, and check the result of importing old SBOMs again. Have another person follow the [restore procedure](#restore-from-a-backup) from a backup on another machine into an empty database, check the master key, data, pending notifications and sign-in, and measure RPO ≤ 24 hours and RTO ≤ 4 hours. |
| **Live integration**: simulated endpoints cannot prove identity isolation, actual delivery or the scope of data sent out. | Deploy both environments from empty machines with the same images. On the connected side, verify direct and proxy sources, company OIDC, authorized receivers and notification content one by one, and compare the assessments and data sent out with the AI disabled, with an OpenAI-compatible API and with Corgi. On the isolated side, verify full and incremental import, matching, notifications and reconciliation after a restore without a network. Verify R03, R04 and R09 again with the same version, and keep anonymized evidence for each item. |

### P1: assessment and operations

- **Versions not covered by an advisory** can affect the list of suspected matches. The product owner confirms the [rules for listing and review](../docs/requirements/mvp.md#如何判定影響) (in Chinese). Use synthetic cases to check that the [assessment screen](#view-risk-assessments) distinguishes versions that are not covered, insufficient data, clear exclusion and failed matching.
- **When background work stops**, the website probe can still look fine, and a failed query of the backup schedule skips that round. Set up external alerts for the Worker heartbeat, source delays, the notification queue, the time since the last successful backup on another machine and free disk space. Rehearse a stop and the loss of the main notification channel, confirm that the people on duty still receive the alerts, and check the recovery times.

### P2: traceability of deliveries

The web build updates packages. Keep the manifest and the acceptance results of the same version, include the digest in the signed approval process, and make sure that a sample can be traced back to each deployed artifact. If the [checks without containers](#checks-without-containers) become a merge condition, a failure blocks the merge, and a pass still needs [manual approval of the release](#after-approval).

## Start in an empty environment

Run this from the root of the repository, with a new dedicated directory and a self-signed test certificate. In a real internal network, use a TLS certificate issued by the company, managed secrets and fixed data paths, and set BIND_ADDRESS and the firewall accordingly. Do not put secrets or real settings files in the repository.

```bash
set -eu
umask 077
export PGHOST=db PGPORT=5432 PGDATABASE=pointer PGUSER=pointer PGSSLMODE=disable
export BIND_ADDRESS=127.0.0.1 HTTPS_PORT=8443
base="$HOME/workspace/tests/pointer/demo"
mkdir -p "$base"
test "$(realpath "$base")" = "$base"
run=$(mktemp -d "$base/demo.XXXXXX")
export TMPDIR="$run"
mkdir -p "$run"/docker/{tls,db,backups}
export TLS_DIR="$run/docker/tls" PGDATA_DIR="$run/docker/db" BACKUP_DIR="$run/docker/backups"
export VERSION="$(git rev-parse --short HEAD)" PGPASSWORD="$(openssl rand -hex 24)"
export APP_PGUSER=pointer_app APP_PGPASSWORD="$(openssl rand -hex 24)"
export BACKUP_PGUSER=pointer_backup BACKUP_PGPASSWORD="$(openssl rand -hex 24)"
export MASTER_KEY="$(openssl rand -base64 32)" PUBLIC_ORIGIN=https://localhost:8443
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$TLS_DIR/site.key" -out "$TLS_DIR/site.crt"
pointer_compose() {
  docker compose --env-file /dev/null -p "pointer-$VERSION" -f deploy/compose.yaml -f deploy/postgres.yaml "$@"
}
pointer_compose build api web
pointer_compose up -d --no-build
pointer_compose ps
pointer_compose logs migrate api
curl --retry 12 --retry-connrefused --retry-delay 1 --fail --cacert "$TLS_DIR/site.crt" https://localhost:8443/health/ready
curl --cacert "$TLS_DIR/site.crt" https://localhost:8443/api/v1/status
```

Open https://localhost:8443/ in a local browser and check the version. The test browser must trust the self-signed development certificate. HTTPS is exposed only through Nginx. The database and the Go service publish no ports. If the migration fails, Compose does not start the new API. When the database is down or the migration is not ready, a running API stays alive, and ready and status return 503. If the front end and back end versions differ after an update, check the deployed version and reload.

- To run the Worker separately, add `-f deploy/split.yaml` in the function after the last settings file and before the arguments. Use `pointer_compose stop worker`, `pointer_compose start worker` and `pointer_compose logs worker` to check stopping and starting. Do not also enable the split profile.
- To use an existing PostgreSQL, remove `-f deploy/postgres.yaml` and state PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSWORD and PGSSLMODE explicitly. The host name must resolve inside the containers. Have the DBA first [separate the accounts](#separate-database-accounts) in a dedicated empty database, and back up existing data first. External connections should use a trusted certificate and verify-full. Flyway and Go share the connection settings. See [.env.example](.env.example).
- To shut down, run `pointer_compose down` with the same settings. It does not delete the data in bind mounts. For a lasting deployment, keep the settings safe and do not generate new database passwords or a new master key.

## Capacity settings for production hosts

The reference host has 8 vCPU, 32 GiB of memory and an SSD, with the application and PostgreSQL on one machine. For the measured scale and results, see the [task log](../docs/tracking/devlog/tasks.md) (in Chinese).

| Setting | Default | Recommended for 32 GiB |
| --- | --- | --- |
| `PG_SHARED_BUFFERS` | 1GB | 8GB |
| `PG_CACHE_SIZE` (only an estimate for the query planner, uses no memory) | 3GB | 20GB |

- The defaults need a host with at least 4 GiB of free memory. Lower them for smaller test hosts.
- With an existing PostgreSQL, the database administrator sets `shared_buffers`, `effective_cache_size`, `work_mem=16MB` and, for SSDs, `random_page_cost=1.1`. The application turns off JIT on its own connections.
- The database at the reference scale is about 6 GB. Estimate the size and time of each backup separately, and reserve space for data, WAL, 30 days of backups and rebuilding during updates.

## Upgrade from V14 to V15

Back up first and plan a maintenance window. Stop the Pointer application and background writes, and then run the Flyway migration. V15 locks the assessment table, backfills component names and software identifiers and creates the risk indexes. On the development host, 510,034 assessments took about 10 seconds, and the table and indexes grew from 346 MB to 680 MB, including space that can be reused after the backfill. Before migrating production, estimate the data volume, WAL, index creation and backup space. Afterwards, check that V15 succeeded, the service is ready and the background heartbeat is present, and then open the system.

## Upgrade from V15 to V22

Back up first and plan a maintenance window. The migrations run automatically, and no data has to be converted by hand.

1. Set `APP_PGUSER`, `APP_PGPASSWORD`, `BACKUP_PGUSER` and `BACKUP_PGPASSWORD`, and then run `pointer_compose up -d`. See [Separate database accounts](#separate-database-accounts). The new Compose refuses to start if any of them is missing. With the old settings, first stop writes, back up, create the two separate accounts and update the managed settings. Then use the new version to migrate and to test that forbidden operations are denied.
2. After the upgrade, background work reads the existing CVE and OSV advisories again and matches all current SBOMs with the new rules. Meanwhile, service pages show that SBOM matching is in progress, and the absence of alerts does not mean that you are safe. Items that were reviewed because sources contradicted each other need a new review if they are now confirmed matches, and can lead to new alerts. When `source.reparse_after` is null everywhere, all advisories have been read again.
3. Matching jobs that failed in the old version run again automatically, and missing matching jobs are added.
4. **Import the existing SBOMs again.** Source packages and epochs of operating system packages are parsed only during import, so keeping the old SBOMs can miss vulnerabilities.

V22 backfills the deployment history and briefly blocks deployment reports while it creates triggers. CD can send the same content again. Migration and matching times at production scale have not been measured, so rehearse with a copy of a backup first.

## Upgrade from V22 to V28

Back up first and plan a maintenance window. The migrations run automatically (`V19` stays an empty number) and add the tables for the v2 features and the indexes for matching:

- `V23`: CI/CD tokens for pushing SBOMs per service, and source coordinates of builds (`repo_url`, `commit_sha`, `branch`, `source_provider`).
- `V24`: affected functionality from public intelligence (`vulnerable_surface`, `surface_extraction`, `surface_source`) and the background job type `ai.surface`.
- `V25`: managed analysis agent settings (`reachability_setting`), the credential type `agent`, and code usage and the analysis queue (`code_usage_assessment`, `analysis_job`).
- `V26`–`V27`: aggregate indexes for the three-layer overview, and indexes for merging vulnerabilities, importing SBOMs and matching (`vulnerability_merged_into`, `sbom_revision_job`, `component_occurrence_rev_pkg/prod`, `affected_package_rev_pkg`).
- `V28`: index of the component list per team (`component_contained`). Creating it blocks SBOM imports. The index for one million components is about 30 MB and took about one second on the development host. Estimate production scale with a copy first.

After the upgrade, system administrators can create `agent` credentials in `/integrations` and enable the managed analysis agent in `/code-analysis`. Until then it stays `off`, and stage 1 notifications are not affected. Service administrators can create and rotate CI/CD push tokens on the service page.

## Upgrade from V28 to V31

Stop writes, back up and first test the restore in a separate empty database. V29 backfills the artifact fields of existing images and updates the trigger for deployment facts, V30 keeps the original environment classes and adds overrides and versions, and V31 stores the evidence of alert matches and the remediation history. Estimate lock time and space with a copy at the same scale, and reserve a window for replays.

After the upgrade, keep automatic recording of fixes off at first, and check old SBOMs, deployment replays, authorization and manual closure. To go back, use a compatible backup and the old program. Never delete migrations. See the [HP12 rehearsal](../docs/guides/husky-acceptance.md#hp12) (in Chinese).

## Upgrade from V31 to V32

Stop writes, back up and test the restore, and then run the migration. V32 adds `delivery_attempt.dispatched_at`, the time at which a delivery request was completely written. Old records keep NULL. A missing value means that there is no evidence of writing, so do not backfill it with `started_at`. After a test delivery, also check the records of the receiver, because the time of writing does not prove delivery.

## Separate database accounts

| Account | Purpose | Permissions |
| --- | --- | --- |
| `PGUSER` | Migration and restore | Owner of the database |
| `APP_PGUSER` | API and Worker | Reads and writes business data. Audit entries can only be added and have their result fields updated. They cannot be deleted or changed otherwise |
| `BACKUP_PGUSER` | Backup | Read only, and can write backup records |

The three sets of accounts and passwords must differ. Accounts have at most 63 bytes. The bundled database reserves `postgres` and `pg_*`.

- **New bundled database**: `postgres-bootstrap.sh` runs only for an empty `PGDATA_DIR`. As `postgres`, it creates three accounts that are not superusers, hands the dedicated database to `PGUSER` and clears the password of `postgres` before TCP opens. The local socket uses peer, and TCP uses SCRAM-SHA-256.
- **Existing bundled database**: an in-place upgrade skips initialization and keeps the original authentication. Have the DBA confirm first that the three accounts can sign in and that their permissions fit. If the old `PGUSER` is a superuser, its rights are not reduced automatically. To switch to an owner with fewer rights, follow the [migration of an old database](../docs/en/deploy/postgres-bootstrap.md): stop writes, make a logical backup, restore it into a new bundled database and keep the old one for a fallback.
- **External databases and password rotation**: for an external database, the DBA creates the three accounts in advance. In both kinds of deployment, the DBA rotates passwords and updates the managed settings.
- **Before migration**: confirm that `PGUSER` owns the database and can create objects in `public`. The application and backup accounts must not be members of the owner role and must not have `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION` or `BYPASSRLS`. `roles.sh` of the bundled database only checks the credentials, sign-in and the permissions above. If it fails, have the DBA resolve it before migrating.
- **After migration**: every Flyway run executes `afterMigrate.sql` to grant permissions again, which also works for restored copies.

## Automatic restart and health checks

Containers restart automatically after a service ends abnormally or the host reboots. Containers stopped by hand with `docker stop` or `docker kill` do not start again. `api` and `web` have health checks, shown in `pointer_compose ps`. The Worker has no HTTP and therefore no health check. Use its log and whether sources update on time. The heartbeat is logged only at startup and when it returns to normal.

**Trace by request ID**: `requestId` in an error message equals the response header `X-Request-Id`. The API log has the form `request failed id=… method=… route=… status=… class=… sqlstate=…`, and the website log also records the upstream status and time of 5xx responses. Neither contains path parameters, query strings or user addresses.

```bash
pointer_compose logs api web | grep '<requestId>'
```

If the API cannot be reached or times out, the website returns 502 or 504 as JSON. Files under `/assets/` can be cached for a long time, and the home page checks its version every time, so users need not clear the browser cache after an update.

## Update base images

The Dockerfiles and Compose pin images by digest and do not pick up new versions. To update, get the index digest with `docker buildx imagetools inspect <image>:<tag>`, change the Dockerfiles, Compose and check.sh together, and scan and accept again. `pointer-web` still updates its system packages during the build, so builds from the same digest at different times can differ.

## Scan images before deployment

`pointer-server` contains only the program and the certificate list, and `pointer-web` updates its system packages during the build. PostgreSQL and Flyway use official images, in which vulnerabilities with a fix can still appear after release. Deployment and acceptance use the same image digests. Install an approved Trivy CLI on an isolated scanning host, define pointer_compose as above with test settings, load all candidate images and update the vulnerability database. The commands below list findings of every severity, which need separate decisions. Exit code 0 does not mean that there are none. When upgrading, update the digests in Compose, the external database test and check.sh together, and rerun acceptance. **This candidate must still not be released.** The user or the security team must decide on the remaining vulnerabilities, see the [release checklist](../docs/requirements/release.md) (in Chinese).

```bash
set -eo pipefail
images=$(pointer_compose config --images | sort -u)
test -n "$images"
while read -r image; do
  trivy image --image-src docker --scanners vuln "$image"
done <<< "$images"
```

## First sign-in

Use a separate administrator account. On a trusted administration terminal and in a password manager, create a random password and a separate TOTP setup key (20 random bytes encoded as 32 uppercase Base32 characters without equals signs), and add the key to an authenticator first. Use SHA-1, six digits and 30 seconds, and synchronize the clocks of the host and the authenticator. The command below continues in the same shell and passes the values to the container through standard input, so that the password and key do not enter the command line, history or logs.

```bash
python3 -Bc '
import getpass, json, sys
print("Administrator account ", file=sys.stderr, end="", flush=True)
name = input()
password = getpass.getpass("Password (at least 12 characters) ")
totp = getpass.getpass("TOTP setup key ")
json.dump(dict(name=name, password=password, totp=totp), sys.stdout)
' | pointer_compose exec -T api /pointer bootstrap
```

The first System Admin can be created only while the account table is empty, and only one of several simultaneous runs succeeds. There are no shared accounts or default passwords. Open PUBLIC_ORIGIN and enter the account, password and one-time code. Sessions last 8 hours by default, set with SESSION_TTL. After LOGIN_LIMIT (5 by default) failures within 15 minutes, the local account cannot sign in for that window, and one audit entry is written. System administrators can unlock it in **Teams and accounts**. A sign-in waiting for verification expires after three minutes, and the page returns to the password step. Codes tolerate a clock difference of 30 seconds either way, and each works once. Disabling an account, changing its grants or forcing a sign-out ends its sessions.

1. In **Teams and accounts**, create a payment team and a logistics team, each with a team owner. Several company roles can be chosen, and each team names its own team owners, developers and viewers. Before you turn on REQUIRE_MFA, confirm that every local account has TOTP. If not, a system administrator can reset it, or the person can add it in **Sign-in security**.
2. Each owner creates their project and services in **Software assets**. In one of its services, the payment team can enter the ID of the logistics team, and the grant does not include the other services of the project. Only the owner of the owning team can change the collaboration scope. Security administrators can see all company services. The setup rights of a system administrator do not include service details.
3. System administrators register, rotate and revoke credentials in **Credentials**. CD credentials are further limited to services the administrator can see and to the named environments. Create separate high-entropy values with a secret manager, at least 32 characters for CD, sent as `Authorization: Bearer <ID>.<secret>`. Verify the grant with `POST /api/v1/services/{id}/deployment-access` and `{"environment":"test"}`. This endpoint adds no deployment. For real reports, see [Report deployments](#report-deployments).
4. Important operations can be checked in **Audit log** by time, operator, action, target and result. Do not put sessions, codes or secrets in name fields. Protect the right to manage containers, and do not export Compose settings that contain real environment variables.

### Change or recover sign-in factors

- **Change your own**: use **Sign-in security** in the page header to change your password or authenticator with your current password and code. Afterwards, every device has to sign in again.
- **Reset by an administrator**: system administrators can reset the password or authenticator of others in **Teams and accounts**, but not their own. The identity provider manages company accounts.
- **Rescue on the host**: if the only administrator loses the authenticator, or nobody can sign in after the master key was replaced, run `reset-account` on the host. Pass `name` and at least one of `password` and `totp` through standard input. After replacing the master key, `totp` is required. The audit log shows `host` as the operator.

  ```bash
  python3 -Bc '
  import getpass, json, sys
  print("Account ", file=sys.stderr, end="", flush=True)
  name = input()
  json.dump(dict(name=name, totp=getpass.getpass("New TOTP setup key ")), sys.stdout)
  ' | pointer_compose exec -T api /pointer reset-account
  ```

### Rename, transfer and disable

System administrators maintain teams in **Teams and accounts**. Owners maintain projects and services on their pages or in **Manage organization and disabled items** below **Software assets**.

- **Transfer**: the operator must own both the original and the new team, otherwise a system administrator does it. The original team keeps no collaboration rights. Transferring a project does not change the owning teams of its services.
- **Conditions for disabling**: disable in the order service, project, team. A service must have no open alerts, and a complete deployment snapshot must confirm that no version runs in production. The system does not close alerts automatically.
- **After disabling**: the service accepts no SBOMs or deployment reports and is no longer matched or alerted. Disabling a team removes its collaboration grants, which must be granted again after it is enabled.
- **CD credentials**: revoke the credentials of the service before disabling it. Afterwards they cannot be used and are not listed, but they work again when the service is enabled.
- **Enable again**: in the order team, project, service. After a service is enabled, its SBOMs are matched again.

## Single sign-on and secrets

- PUBLIC_ORIGIN must be the HTTPS origin that users actually open, including a port other than the default, without a trailing slash. Set OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET, register the callback `<PUBLIC_ORIGIN>/api/v1/oidc/callback` and enable Authorization Code, PKCE S256 and openid. The API must be able to reach the discovery document, keys and token endpoint of the company and verify their certificate.
- An administrator creates OIDC accounts in advance with the subject of the identity provider. Accounts are matched by issuer and subject, without automatic linking by email or remote roles. Signature, issuer, audience, expiry and nonce are verified according to [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) and [go-oidc](https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc). M1 accepts only mfa in the amr array of a verified ID Token as proof of multiple factors. The two administrator roles always require it. Ordinary company accounts follow the company policy, and with REQUIRE_MFA=true they need this proof as well.
- MASTER_KEY is the standard Base64 of 32 random bytes. Inject the same key into every process and store it apart from the PostgreSQL backups. It encrypts TOTP settings and integration secrets with AES-256-GCM and protects the short-lived cookie of the OIDC flow. If you simply change it, existing ciphertext cannot be decrypted. Rotating integration secrets does not replace the master key. Local passwords use Argon2id, following the [OWASP advice on storing passwords](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- Writes from the website must carry the exact Origin and `X-CSRF-Token`. Get csrf from `GET /api/v1/sessions/options` before sign-in and from `GET /api/v1/me` afterwards. Cookies are Secure, HttpOnly and SameSite=Lax. For API fields and errors, see [OpenAPI](../contracts/openapi.yaml).

## Enable intelligence sources

The migrations create 15 public sources, all disabled by default, and the system does not connect to the outside on its own. System administrators can enable them one by one in **Intel sources**, change their interval, update them at once or add HTTPS sources.

| Data | First update | Afterwards |
| --- | --- | --- |
| CVE List | Changes of the last seven days | Record by record from the official change log |
| NVD | The whole history in batches. The page shows progress, and an interrupted run continues with the next page | By modification time |
| CISA KEV | The complete catalog | Checks the complete catalog every time. Removed items are marked as withdrawn. If the number of entries drops sharply, the update is rejected and the old data kept |
| OSV ecosystems | The complete archive | Record by record from the change list |
| RSS, Atom | Current content | Current content |

- **Outside connections**: the host must reach each source over HTTPS. To use a company proxy, set `SOURCE_PROXY`, and the proxy resolves and limits destinations. When connecting directly, the program refuses private and reserved addresses. For internal mirrors, add the host names to `SOURCE_INTERNAL_HOSTS`, separated by commas. Listed hosts are always reached directly, without the proxy. Redirects are accepted only to the source itself and hosts listed in advance.
- **BleepingComputer**: this source answers programs with 403 and stays disabled. The program does not pretend to be a browser.
- **Trust level**: new sources are always level C, for reading and early warnings only. Administrators can request a change, which takes effect after a security administrator approves it.
- **Overdue updates**: if a source has not succeeded for more than its interval plus two minutes, all pages say so. After a failure, the existing data and the last successful time stay.
- **Partly unreadable content**: an RSS or Atom update succeeds if it has any usable item, and the number of rejected items is shown separately. CVE, NVD and OSV retry unreadable records automatically and are marked as partly complete meanwhile.
- **Download limits**: a download stops after 60 seconds without data. The whole download is limited to 2 minutes plus 1 second for every 256 KiB of the size limit.
- **A period missing from the change log**: after a long interruption, the change log of CVE List may no longer contain the time of the last update. The page then shows the missing period, and the source stays overdue. To fix it, disable the source, import an offline bundle that covers the period and enable it again.
- **Temporary space**: OSV archives are saved in `/tmp` of the container and deleted afterwards. npm is about 230 MB, so reserve 1 GB.

## Update intelligence in an isolated environment

If Pointer cannot reach public sources, use another host with a connection to collect intelligence and create a signed file with `pointer-cli`, then move the file by hand and import it. That host needs no company SBOMs and no database. The tool is included in the `pointer-server` image.

**The first time**

1. On the connected host, create a dedicated directory and a signing key, and note the fingerprint shown. Only the owner can read the private key. Do not bring it into the internal network.

   ```bash
   mkdir -m 700 pointer-intel && cd pointer-intel
   pointer_cli() { docker run --rm -i --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work --entrypoint /pointer-cli "pointer-server:$VERSION" "$@"; }
   pointer_cli key create --private signer.key --public signer.pub
   ```

2. A security administrator registers the content of `signer.pub` in **Threat intel**, **Offline import**, and checks the fingerprint over another channel such as the telephone.
3. Create a full bundle. The first one fetches the whole NVD history and takes half an hour or more. If it is interrupted, running it again continues where it stopped.

   ```bash
   pointer_cli bundle create --state state --key signer.key --out full.zip
   ```

4. Move `full.zip` into the internal network and have a system administrator upload it in **Offline import**. The first import takes about 10 minutes, depending on the host. The page shows the import time and the date covered by the data separately.

**Regular updates afterwards**

```bash
pointer_cli bundle create --state state --key signer.key --mode incremental --out update.zip
```

- **Incremental bundles**: they continue from the previous bundle by default. If the internal network missed one, the page shows the present version, for example 5. Create it again with `--mode incremental --base 5`. If you cannot tell the version, use a full bundle.
- **Sources that cannot be read**: temporary errors are retried automatically. If they persist, no file is created, and the data fetched so far is kept for next time. To create a bundle anyway, add `--allow-stale`, and the failed sources keep their earlier data and dates. `history_gap` means that the change log of the source lacks a period. Create a full bundle with a new state directory.
- **Your own sources**: get the default list with `pointer_cli sources`, edit it and pass it with `--sources sources.json`. Sources that the internal network does not know become level C after import, and a security administrator must approve them before they count in assessments.
- **Sources must stay disabled**: a source that is updated online inside the network does not accept bundles.
- **Through a proxy**: add `-e SOURCE_PROXY=http://proxy.example:3128` to `docker run`.
- **Private key in a secret manager**: use `--key -` and pass it through standard input instead of saving a file.
- **Rotate the key**: create a new one, register its public key, switch to the new private key, and then revoke the old one.
- **State directory**: `state` records the data and versions collected. Reserve 5 GB and use the same one every time. If it is lost, create a full bundle again.
- **File limit**: set `BUNDLE_MAX_BYTES` in the internal network, 2 GiB by default and 4 GiB at most. During an upload, `/tmp` of the API and of the Worker each need that much space, and the database also holds a temporary copy during the import.

To verify a file without Pointer, unpack it, run `openssl pkeyutl -verify -pubin -inkey signer.pub -rawin -in manifest.json -sigfile manifest.sig` and then compare the SHA-256 of each file in the manifest.

## Read intelligence and follow topics

This works as soon as sources are enabled, without a team or an SBOM. The home page arranges to-dos and intelligence by role. Without an SBOM, it says that company risk has not been assessed.

- **Threat intel**: in **Security news** and **Vulnerabilities** you can search for CVE IDs, products or keywords. **Known exploited** lists CISA KEV. Vulnerability details show the affected range, fixed versions, the score of each source and the company impact you may see.
- **Unconfirmed intel**: only reported by the media, without a reviewed source to back it. If the title refers to an ongoing attack, the security team is notified separately, but no company service is assessed as affected because of it.
- **Watchlists**: you can follow products, packages, vendors, keywords, technology categories, specific CVEs or a minimum severity. Team owners can create lists for all members. New intelligence is announced inside Pointer, at most once per hour and list.

## Import SBOMs

The owning team opens **SBOMs** of the service in **Software assets**, uploads CycloneDX JSON 1.6 or 1.7 and enters the build identifier and version. You can try it with the [synthetic SBOMs](samples/README.md). The page lists the coverage and gaps of the five component types. “Unknown” does not mean safe.

- You can leave the page during the import. When you return, it continues to show the progress.
- **Operating system packages**: advisories for rpm, deb and apk refer to source packages. If the SBOM does not list them, the page says that source packages are missing. Matching continues with the existing names but can miss vulnerabilities. Syft does not mark Debian packages with the same name as their source, so they often appear as partly listed.
- `SBOM_MAX_BYTES` sets the file limit, 20971520 (20 MiB) by default and about 64 MiB at most. The limit of the web server is 64 MiB. To go beyond it, also change [nginx.conf](../apps/web/nginx.conf).
- For an old version added later, tick the historical mark and enter evidence that it stopped running, and the import sends no warning. Without evidence it still warns, and the team owner or a security administrator can add the evidence on the SBOM page later.

## View risk assessments

After an SBOM is imported or intelligence is updated, the system matches automatically inside the network. In **Assessments** you can filter by vulnerability, component, result and handling time, or you can come from a service or SBOM page. Each entry shows the reasons, the advisory revision and score used, dependency paths and earlier assessments.

| Result | Meaning and next step |
| --- | --- |
| Confirmed match | The component and version match the advisory. CVSS 9.0 or more, or exploited, is **Immediate**. 7.0 to 8.9 goes to the **Daily digest**. Both open alerts. Everything else is **Watch** |
| Suspected match | The version is missing, only the name or CPE matches, there are platform conditions, or trusted sources contradict each other. A security administrator enters a conclusion and its basis on this page |
| Not affected | The advisory clearly excludes this version, or the version contains the fix |
| Undetermined | The SBOM does not provide the necessary data, which does not mean safe. Complete the SBOM and import it again |

If matching fails, the service and the home page say **Matching failed**, and system administrators get the notification **Risk matching failed** once per outage. The system retries after 5, 10, 20 and 40 minutes and then every hour. Look at the Worker log. Until it recovers, the absence of alerts does not mean that you are safe.

Assessments use only level A and B sources. They are recalculated automatically after a source changes its level or an advisory is revised or withdrawn.

Security administrators can filter for suspected matches, select several and review them with one conclusion, at most 100 at a time.

## Trace impact and compare SBOMs

- **From a vulnerability**: **Internal impact** on the vulnerability page lists the services, alerts and running versions per environment that you may see, and the dependency path from the application to the affected component. If the SBOM has no dependency relations, it says **Dependency data incomplete**.
- **From a service**: **Software assets** lists the open alerts and production versions of projects and services. The service page brings together alerts, deployments, SBOM completeness, the vulnerabilities of the 12 most recent builds and eight weeks of alert changes. Every chart can also be read as a table.
- **Compare SBOMs**: open **Compare SBOMs** on the service page and choose any two. The page lists new, fixed, remaining and undetermined vulnerabilities and the version differences of components. The address keeps your choice, so you can send it to colleagues, who still need permission to see the service.
- **Look up components**: **Components** brings together the package versions used by all services. You can show only those with vulnerabilities, and expand where they are used and how they came in.

“Fixed” only means that the SBOM no longer matches. Whether production has been updated is stated in the deployment text of the same row. The page marks separately if an old version is still running, if there is no complete snapshot or if the SBOM of a running version is insufficient.

## Report deployments

Open **Deployments** of a service in **Software assets** to see the versions running in each environment, their counts, SBOM gaps and the report history. A release first sends a deployment event and, when it is finished, a complete snapshot. Only a complete snapshot can prove that the old version has exited.

```bash
curl --fail-with-body "$POINTER_URL/api/v1/services/$SERVICE_ID/deployments/snapshots" \
  -H "Authorization: Bearer $POINTER_CD_TOKEN" -H 'Content-Type: application/json' -d '{
  "snapshotId": "rollout-08", "environment": "production", "observedAt": "2026-12-23T02:00:00Z", "complete": true,
  "members": [{"buildId": "pay-1.5", "imageDigest": "sha256:<64 hexadecimal digits>", "count": 10}]}'
```

- **Identifiers**: use values for `eventId` and `snapshotId` that are unique in the process, such as the pipeline number. After a timeout, send the same content again, which creates no duplicate. `buildId` must be the same as in the SBOM import.
- **Time of observation**: enter when you actually looked at the platform, and keep the host clock synchronized. The system sorts by this time and not by the order of arrival.
- **Without a CD integration**: the owner of the owning team or a security administrator can register a deployment by hand on the same page, with evidence. If it disagrees with CD reports, it is marked **Deployment needs confirmation**.
- **Names of production**: if the company uses other names, set `PRODUCTION_ENVIRONMENTS`, separated by commas. Environments without an override follow the new default from their next report. A class set by a service administrator on the service page takes precedence.
- **Automatic recording of fixes**: `AUTO_REMEDIATION` is off by default. After upgrading to V32 and checking deployment times, artifact digests, source coordinates and version matches, set it to `true` on both the API and the worker. A reassessment marks only production alerts with complete evidence as pending verification, and a person still has to close them. Turning it off stops new records, while cases already recorded are still checked for invalid evidence and rollbacks.

## Handle alerts

**Alerts and triage** lists open alerts by default and can be filtered by vulnerability, state, handling time and person. You need permission to work on the service. Viewers can only read.

1. **Take over**: you become responsible, and the unattended timer stops. If necessary, assign it to a colleague with permission.
2. **Work on it**: start the work, and choose **Submit fix** when the fix is live. Comments go into the activity history.
3. **Close**: the page lists the evidence still missing. **Verify and close** is available only after every affected version has exited and a complete snapshot confirms it. If you roll back to an affected version, the system opens a linked new case.

If a fix is not possible soon, the owner of the owning team requests risk acceptance on an alert in progress, with scope, reason and period, at most one year. It takes effect after another security administrator approves it. If the vulnerability enters KEV, becomes critical or a new affected version appears, it needs another review. If it is not fixed at expiry, it reopens.

## Set up notifications

Notifications inside Pointer need no setup. Read them in **Notifications** after signing in. A system administrator enables email and Slack.

1. **Register secrets**: in **Credentials**, add the SMTP password and the Slack bot token (starting with `xoxb-`). The Slack app needs the `chat:write` permission and must join the channels to notify.
2. **Enable channels**: in **Notification settings**, enter the mail server and sender address and choose the secret. STARTTLS, TLS and sign-in with a password (AUTH PLAIN) are supported. Unencrypted connections are only for internal servers without sign-in.
3. **Send a test**: on the same page, send one to a receiver you are allowed to test, and check that the result is **Sent**.
4. **Set recipients**: enter personal mailboxes in **Teams and accounts**. In **Notification policies** of **Notifications**, team owners add shared mailboxes and Slack channel IDs, or set different recipients for a service. Security administrators set the management group on the same page.

| When | Default recipients |
| --- | --- |
| CVSS 9.0 or more, or exploited | The responsible team and the security team at once |
| Daily at 09:00, Mondays at 09:00 (Asia/Taipei) | Digests for each team and the security team |
| Critical alert unattended for 4, 24 and 48 hours | Team owner, security administrators, management group |

- **Failed deliveries**: retried after 1, 5, 15, 30 and 60 minutes, and then reported to system administrators inside Pointer. See the reason in **Delivery log** of **Notification settings** and resend from there. Other channels are not sent again. If the result is **Result unknown**, ask the recipient first.
- **Outside connections**: Slack shares `SOURCE_PROXY` with the intelligence sources. To use an internal gateway, set its HTTPS address in `SLACK_API_URL`, which is `https://slack.com/api` by default. Email connects directly to the configured server. An isolated environment can use only notifications inside Pointer and internal email.
- **Browser pop-ups**: users turn them on themselves in **Notifications**, and they appear only while a Pointer page is open.

## Enable the AI assistant

AI is off by default. When it is on, the system turns public news and advisories into summaries in Traditional Chinese, categories and a daily digest. Matching, alerts and notifications do not use AI and continue if the provider is down.

1. **Register the secret**: a system administrator adds an API key of type AI in **Credentials**. For Corgi, enter the Workspace API key, which needs the `discover` and `invoke` permissions of the project. Skip this for OpenAI-compatible endpoints that need no key.
2. **Choose a provider**: in **AI assistant**, choose one, enter its address and save.

| Provider | What to enter |
| --- | --- |
| OpenAI-compatible API | Base URL (for example `https://api.example/v1`) and model name |
| Corgi | Gateway URL (without `/v1`), project ID or slug, and agent alias. The agent must accept `{"text": "…"}` and return the JSON described |

3. **Test**: choose **Run test** on the same page. The system sends a fictional report and shows the reply.

- **Addresses**: only HTTPS is accepted. For internal endpoints, first add the host name to `SOURCE_INTERNAL_HOSTS`. Other addresses share `SOURCE_PROXY`.
- **Volume**: at most 200 items in 24 hours by default, which you can change on the settings page. Retries add to the actual number of requests.
- **Data sent**: only the text and numbers of public documents, without services, SBOMs, deployments, alerts or source names. See the [interface contracts](../docs/en/architecture/interfaces.md#ai-assistant).
- **Daily digest**: covers the 24 hours before the daily digest time in **Notification settings**. None is created on days without public intelligence.

## Change retention periods

The system cleans up once a day. After a first installation or an upgrade, it waits one more day. First confirm the periods in **Data retention** under **Administration**.

| Data | Default |
| --- | --- |
| Historical SBOMs | 2 years |
| News text | 180 days, with shorter or longer periods for individual sources |
| News titles, links and AI summaries | 3 years |
| Closed alerts | 5 years after closure |
| Audit log | 3 years |
| Notifications and delivery records | 1 year |
| Background job records | 90 days |

- **Data that is never cleaned up**: vulnerability records, the latest SBOM of each service and deployment records have no limit. SBOMs that are still deployed, have open alerts or are under an audit hold stay beyond their period, and the page lists how many are kept and why.
- **Audit holds**: security administrators name a service or a single build on the same page, with a reason and period. After a hold is removed, expired data is deleted at the next cleanup.
- **Container logs**: managed by the Docker host and not covered by these settings. To keep them for 90 days, set the Docker log driver to `journald`, and set `MaxRetentionSec=90day` and enough space on the host.

## Back up the database

The `backup` service starts with the system and backs up to `BACKUP_DIR` daily at 02:30 and 14:30 by default. The separate storage keeps the files according to its policy (30 days by default). Times follow the time zone in **Notification settings** and can be changed with `BACKUP_AT`. The new writer does not delete old files, and `BACKUP_KEEP_DAYS` only records the policy, so set up the lifecycle and capacity alerts of the storage separately. Two backups a day make sure that data less than 24 hours old is available even if one is interrupted. A missed backup is made after the service returns.

- **Location**: mount `BACKUP_DIR` on storage of another host and restrict access. Backups contain company SBOMs and alerts. The integration secrets in them are encrypted.
- **Master key**: `MASTER_KEY` is not in the backup. Keep it in a secret manager under the care of different people. If it is lost, integration credentials must be registered again, and the authenticators of local accounts must be bound again with the [rescue on the host](#change-or-recover-sign-in-factors).
- **Other settings**: also keep the environment variables and TLS certificates separately, because a restore needs them.
- **See the state**: system administrators see the records in **Backup and recovery**. After 26 hours without success, the system sends a notification.
- **Back up now**: before an upgrade, run `pointer_compose exec backup /bin/sh /backup.sh now`.

## Restore from a backup

Restore into a new data directory and keep the original for inspection. The steps below continue with the original `pointer_compose` and environment variables. Choose the latest `.dump` file from `BACKUP_DIR`.

1. Stop the original system and note the time of the interruption. If the original host is no longer usable, use the last time it was known to work. If you cannot tell, leave out `--stopped-at` in step 4.

   ```bash
   pointer_compose down
   export PGDATA_DIR=/srv/pointer/db-restored
   mkdir -m 700 "$PGDATA_DIR"
   ```

2. Start the empty database and restore. The program first checks the SHA-256 of the file and refuses to run if the database is not empty.

   ```bash
   pointer_compose up -d --wait db
   pointer_compose run --rm --no-deps restore pointer-20261224T063000Z.dump
   ```

3. Run the migration. A backup from an older version is upgraded here. Backups contain no accounts, so first confirm that the [three accounts](#separate-database-accounts) are ready. The migration grants permissions again. With an existing PostgreSQL, add `--no-deps`.

   ```bash
   pointer_compose run --rm migrate
   ```

4. Fetch the master key from the secret manager, set it as `MASTER_KEY` and check the pending notifications. If the key does not match, the command fails and the data does not change.

   ```bash
   pointer_compose run --rm --no-deps api recover --stopped-at 2026-12-24T17:20:00+08:00
   ```

5. Start the services, and have a system administrator open **Backup and recovery**.

   ```bash
   pointer_compose up -d
   ```

6. Check each entry in **Notifications held after the restore**, send a test in **Notification settings**, and confirm that the intelligence sources update again.

| Pending notification in the backup | What happens |
| --- | --- |
| Was due only after the interruption | Never sent, so it is sent automatically |
| The alert is closed or the recipient has changed | Skipped |
| Others | May have been sent. Left for an administrator to send or skip, with reason and evidence |

- **Everyone signs in again**: all sessions end, because someone may have been disabled or signed out after the backup.
- **Changes after the backup**: teams, SBOMs, deployments and handling records must be entered again or sent again by CI/CD. Vulnerabilities found again are notified again, even if the original system had already done so.
- **If you skip step 4**: at its first start, the service still recognizes the restored database and holds the existing pending notifications. You can run step 4 later to add the time of the interruption.
- **Not supported**: if you copy the data directory or use a disk snapshot, the system cannot tell that it is a copy and may send old notifications again. Use the backup files described here.
- **With an existing PostgreSQL**: have the DBA create an empty database and separate the accounts, and start with `restore` in step 2. The included backup tools are version 17. If the server is newer, use `pg_dump` and `pg_restore` of its version.

## Rerun the acceptance tests

On a local Docker host, install Go 1.27.5 or later (older Go versions download it automatically), Node 22.24 or 24, npm, Chrome, Python 3.11+, OpenSSL and rsync. Run `bash deploy/check.sh T03`. The argument is the task number (for example `T03` or `M6-load`), which decides the directory under `~/workspace/tests/pointer/`. The script creates an isolated copy, runs the Go tests (with a real PostgreSQL), the OpenAPI validation and the image builds side by side, and then deploys the four topologies in parallel and verifies them with HTTPS probes, the API, a browser and the process logs. Every API response is checked against OpenAPI. The test settings create a second, separate PostgreSQL, synthetic intelligence sites, a proxy, mail and Slack receivers and a simulated AI provider. One of the deployments is completely offline, is updated with offline bundles and compared item by item with the assessments of the direct and proxy modes. Another deletes its database container, restores from a backup into a new data directory and records the RPO and RTO. The test networks use small unused subnets in 198.18.0.0/16. At the end, the dedicated containers and networks are removed. On success, the images of the run are removed, and after checking the mounts, the copy, temporary files, caches and synthetic data are cleaned up, leaving `evidence/` and `KEEP.md`. On failure, look into the directory of that run, and confirm that containers and mounts are gone before cleaning up. A separate HTTPS container that issues test tokens simulates the company side. No real company OIDC was connected.

With `LOAD=1`, the same images run a load comparison on the same machine after functional acceptance. It needs about 50 more minutes, 20 GB of disk and at least 11 processor cores, for example `LOAD=1 bash deploy/check.sh T14`. The data has 1,000 services, 5 million components and 500,000 vulnerabilities. 50 people work at the same time for 30 minutes, while advisories that match 1, 100 and 1,000 services are added, and speed, matched services and first deliveries are checked. The results are in `evidence/load.json`.

For the formal reference load, first prepare a separate host as described in [Separate load generator](tests/load/README.md), and then run `LOAD=1 LOAD_SSH=load-reader bash deploy/check.sh M24-load` on the site host. Each alert is timed from `notice.created_at` of its first critical notice to its first `delivery_attempt.dispatched_at`, and each set takes the slowest value. Missing or reversed times count as `unsent`. `referenceCandidate=true` still needs manual review.

### Find regressions quickly

In an isolated copy, first run the [Vue unit tests, build and separate UI regression](../docs/en/guides/local-development.md#3-frontend-vuets-build-unit-tests--8-viewport-ui-regression). These checks are independent of `check.sh`. Run the Go measurement below in `services/server`, with a separate TMPDIR, GOPATH and GOCACHE. It needs no database.

```sh
go test ./internal/intelligence -run '^TestIdentities$' -bench '^BenchmarkIdentities$' -benchmem -count=5 -cpu=1
```

The three data sets give one advisory 1, 200 and 5,000 different CVEs. Compare the time and allocated bytes per operation, and keep the conditions of the host, toolchain and load. This measurement contains no database, network, version assessment or delivery. `TestGatherScopesInventoryButNotAdvisory`, which uses a database, verifies the two matching scopes of SBOMs and advisories. The reference load still decides the end-to-end times.

### Tell connection waits from query time

`tests/load/limits.yaml` for acceptance turns on `POINTER_LOAD_TIMING=1` only in the load API. It is off in ordinary deployments. `pool` in the response header `Server-Timing` is the time in milliseconds to obtain a PostgreSQL connection, including the cost of a new one. Look at `pool`, `slowestAcquisitions` and `slowestRequests` in `load.json`, and compare them with the database activity by `at` (Unix milliseconds). The upstream time contains obtaining the connection, authorization and processing of the response, so it is not the time of the SQL.

To replay the queue situation, use an isolated acceptance copy in which `load.py up` has run, with the same VERSION and environment, and run `python3 -B deploy/tests/load/load.py queue` on its own before `down`. Each of three rounds sends 40 slow and 10 simple requests, with 350 milliseconds between the groups. The simple ones go last, first and last. The results are written to `evidence/queue.json` and do not count in the 30-minute load percentiles. An ordinary `LOAD=1` run cleans up automatically and does not include this extra situation.

### Preloaded acceptance and review

Run this with an isolated copy, a clean environment and a managed Trivy cache. For trials, a snapshot may be at most seven days old. Use the complete CISA JSON for KEV. The template of the decision file is `{"format":1,"candidate":"<index SHA256>","items":[]}`, and the fields of each item are in [tests/risk.py](tests/risk.py). Every high, critical, unknown and KEV finding needs either evidence that it does not apply or an approved exception with an end date. After a fix, scan a new candidate. Archive passed.json, the original reports and the decisions, and include their digests in R11 of both sites. An administrator makes the PR check a required condition. Freeze the evidence of both sites with the row template in tests/risk.py. Missing or expired evidence blocks production. Set VERSION before running. Preloaded mode keeps both images.

```bash
PRELOADED_MANIFEST="$BUNDLE/manifest.json" bash deploy/check.sh M16
python3 -B deploy/risk.py "$BUNDLE" kev.json decisions.json results --sha256 "$INDEX_SHA" --platform linux/arm64
python3 -B deploy/evidence.py evidence.json "$INDEX_SHA" linux/arm64
```
