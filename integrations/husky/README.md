# Husky plugin and Pointer SBOM CLI

English | [繁體中文](README.zh-TW.md)

Use Python 3.11 or later in a controlled CI workspace. Only the standard library is needed. Copy this directory to an isolated test directory without `local/`, and point temporary files and caches there. Run the commands below inside the copy. Every service and every build uses its own configuration and a new output directory.

## How to connect Husky

`pointer-prepare` in [plugin.yaml](plugin.yaml) only prepares the SBOM. A successful Runner means that the attachments were produced. To confirm that Pointer received them, check the `jobId` of the separate upload job. To confirm the import, check for `completed`. Look up the assessment on the service page.

1. Build and approve the images as described in [Containers and Husky](#containers-and-husky). Replace `runtime.imageId` with the approved ID of your workspace. A published version cannot be reused. When you update the image, set a new `metadata.version` and update the pipeline binding.
2. In the Husky pipeline, set `trigger=pipeline.succeeded`, and use the published `versionId` and `onError=continue` for the step. These belong to the pipeline settings, so do not add them to the manifest. Monitor plugin failures separately.
3. For Spring, fill in a trusted [config.example.json](config.example.json) and put it at `/husky/artifacts/config.json`, with the SBOM of the same build at `/husky/artifacts/spring/bom.cdx.json`. The cli image is enough when the SBOM already exists. To generate a missing file, you need generator and the matching build inputs.
4. Fetch `bom.cdx.json`, `build.json` and `result.json` from `/husky/output/ci/` and put them in one writable directory, such as `orders-42/`. Get `config.json` and the expected digests separately from the trusted CI configuration. Inject the token only in a separate job that may reach Pointer, and run `python3 -I -B pointer.py upload config.json orders-42 --timeout 60`. Save the result of each step first, because the next command updates the same `result.json`.
5. Trigger a separate CD job only after the deployment succeeds. Get the deployment evidence from `deployment.succeeded` and choose event or snapshot as in the [deployment example](../../docs/en/guides/ci-cd-and-agent-integration.md#configure-environments-and-report-observed-state). Running the report job again does not deploy again.

### API and replay

The base is `https://<Pointer host>/api/v1/services/{id}`. `api` in `config.json` ends at `/api/v1`, and the numeric `serviceId` is a separate field. [OpenAPI](../../contracts/openapi.yaml) decides the complete fields.

| CLI | Method and relative path | Authorization, results and basis for replay |
| --- | --- | --- |
| upload | `POST /sboms/ingest` | The `sbom:ingest` token of the service. The multipart form carries `file`, the build fields and `ingestSource=husky`, and the header carries `Idempotency-Key`. After 202, save `jobId`, `sbomId` and the internal numeric `buildId` first |
| poll | `GET /sboms/ingest/jobs/{jobId}` | Same service, with the identity of the original token, which must still be valid. Continue querying once the job number is known. The Location of the 202 is for signed-in users |
| event | `POST /deployments/events` | The CD credential of the service and environment. Keep the original `eventId` together with the original JSON. After 200, read `id` and `state` |
| snapshot | `POST /deployments/snapshots` | As above, and replays reuse `snapshotId`. List each external build name only once. Mark it complete only if you report all versions and counts |

`buildId` in CD is the CI name as a string (such as `orders-42`, which is also `buildName` in the 202). If the same identifier with different content returns 409, check the original first. The CLI uses the environment variable named by `tokenEnv` or `cdTokenEnv`, and the CD value has the form `ID.secret`.

- SBOM files are limited to 20 MiB by default (`SBOM_MAX_BYTES`), accepted requests to 64 MiB, with at most 50,000 components and 500,000 dependency edges. The body of a deployment event is limited to 8 KiB, and a snapshot to 512 KiB and 1,000 members. On 413, check size and structure. A snapshot with too many members returns 422, so check its scope and duplicate builds. If you cannot report completely, leave it unknown. Never mark the parts of a split snapshot as complete.
- `runtime.timeoutSeconds=300` applies to preparing attachments. `--timeout` of the separate CLI is 60 seconds by default (1–3600). upload and the following poll share the time limit and three extra retries. The first query runs at once, and while the job is in progress the next one waits a second. Avoid parallel polling of the same job.
- For performance acceptance, record separately the time from POST to 202, from 202 to the completed import, until matching is done, and until CD reports are received. Add the SBOM size in bytes, the number of components and snapshot members, and the number of retries. The [local measurement](../../docs/guides/husky-acceptance.md#接收端效能) (in Chinese) covers only part of the server work.

## Offline trial of four stacks

Run these commands in a clean copy. The fixed SBOMs contain only a few known components for drills without a network and are no release evidence. You need no build tools, no cdxgen and no credentials.

```sh
./examples.sh prepare fixed
python3 -B -m unittest -v
```

| Source | Configuration | PURLs that must be found (ignoring qualifiers and subpath) |
|---|---|---|
| spring | config.example.yaml | pkg:maven/org.springframework.boot/spring-boot@3.3.0, pkg:maven/org.springframework/spring-core@6.1.8 |
| vue | config.vue.json | pkg:npm/vue@3.5.22, pkg:npm/vite@7.1.12 (development) |
| node | config.node.json | pkg:npm/is-odd@3.0.1, pkg:npm/is-number@6.0.0 (indirect) |
| go | config.go.json | pkg:golang/github.com/google/uuid@v1.6.0 |

config.example.yaml uses the JSON subset of YAML 1.2, which is all the CLI reads. The old entry config.example.json is kept. Source directories are relative to the configuration, and sbom and jar are relative to the source. For a single stack, run the commands below. For other stacks, replace the configuration and output directory according to the table.

```sh
python3 -I -B pointer.py validate config.example.yaml check-42
python3 -I -B pointer.py prepare config.example.yaml orders-42
```

validate only checks existing files. prepare keeps the original bytes of a valid 1.6 / 1.7 file and writes build.json and result.json. It checks the SHA-256, source conflicts, component versions, dependency references and every expected item, but not the complete JSON Schema. It stops on a wrong version or insufficient data, and generates a 1.6 file only when the file is missing. For real use, a trusted CI writes the approved HTTPS API, service ID, credential alias, source coordinates, release artifact digest and SBOM digest, replacing every sample value. Configure each service and workspace separately. Source attachments must not control the destination, the CLI or secrets. Check first that the SBOM contains no secrets.

## Build and generate SBOMs

Run this in another clean copy, with ROOT set to the absolute path of a dedicated test directory. First warm the caches in a build area that can reach approved package repositories. Use Node 22.24.0, npm 10.9.9, JDK 21, Maven 3.9 and Go 1.27.5. The npm registry uses the three package-lock.json files, Maven Central uses the Spring Boot parent, and the Go proxy uses go.mod and go.sum. Keep the npm cache for the same platform, the complete tool/node_modules, the Maven repository with plugins, the Go module cache and the toolchain.

```sh
export HOME="$ROOT" TMPDIR="$ROOT" npm_config_cache="$ROOT/npm"
export GOMODCACHE="$ROOT/modules" GOCACHE="$ROOT/gocache"
export MAVEN_OPTS="-Duser.home=$ROOT -Djava.io.tmpdir=$ROOT -XX:-UsePerfData"
npm ci --prefix tool --ignore-scripts --no-audit --no-fund
(cd spring && mvn -B package && jar tf target/orders-1.0.0.jar | grep BOOT-INF/lib)
(cd vue && npm ci && npm run build && tar -czf "$ROOT/storefront.tgz" dist)
(cd node && npm ci --omit=dev && npm ls --omit=dev --all && npm pack --pack-destination "$ROOT")
(cd go && go mod download && go build -o "$ROOT/agent" . && go version -m "$ROOT/agent")
```

To rebuild without a network, add npm ci --offline, mvn -o and GOPROXY=off, and fill any missing cache first. Generate SBOMs in an isolated job without credentials or outside connections. The commands below select the inputs from the copy of the previous step, without the fixed SBOMs, the symbolic links in node_modules or other workspaces. Keep the JAR and Go cache of the same build.

```sh
export PATH="$PWD/tool/node_modules/.bin:$PATH"
mkdir "$ROOT/scan"
rsync -a --exclude=local/ --exclude=bom.cdx.json --exclude=node_modules/ --exclude=dist/ \
  pointer.py examples.sh config.* spring vue node go "$ROOT/scan/"
cd "$ROOT/scan"
./examples.sh generate generated
```

- cdxgen 11.11.0 scans the executable JAR packaged by Maven, and the indirect dependencies in BOOT-INF/lib are checked. A thin JAR alone is not enough. If spring-boot, spring-boot-autoconfigure or spring-boot-jarmode-tools are wrongly assigned to org.springframework when offline, the CLI cross-checks the Maven starter parent in the package, the path of the embedded JAR, the class namespace, and the module name and version. It corrects the group and PURL only if the evidence agrees, and keeps the original bom-ref. If the evidence is insufficient, it reports incomplete_bom.
- npm is bounded by the lock file of each project, and dev marks npm:development. Vue must include build dependencies. For Node, compare the actual release tree with npm ls. Do not deliver only dist or scan other workspaces along with it.
- Go is resolved from go.mod, go.sum and the local cache. An empty version of the root module is filled with the build version. This sample has no replace. For a real release, compare the replaced modules and versions of go version -m first, update expected, and stop if you cannot prove them. Dynamic loading, operating system packages and unresolved private dependencies remain unknown.
- Pass the sbomSha256 from the standard output of the generator over a trusted CI channel to POINTER_GENERATED_SHA256 of the upload step of the same service. Do not trust the attachment that is to be verified. If a tool, version or required component is missing, keep the reason for the failure. The secure mode of the tool does not replace container or network isolation.

## Upload and follow up

Inject the service token named by tokenEnv only in the authorized step. For an internal CA, you can use SSL_CERT_FILE. The CLI does not follow redirects and ignores Location in responses. Let CI allow this step to fail, and keep the output with restricted access for replay.

```sh
# Each line belongs to a different authorized job and uses the fixed output of prepare. For generated files, use generated.
python3 -I -B pointer.py upload config.example.yaml fixed/spring --timeout 60
python3 -I -B pointer.py upload config.vue.json fixed/vue
python3 -I -B pointer.py upload config.node.json fixed/node
python3 -I -B pointer.py upload config.go.json fixed/go
# When the jobId is known, only query it, for example 8
python3 -I -B pointer.py poll config.example.yaml fixed/spring 8 --timeout 60
```

- upload verifies the attachments, sends the multipart form, saves the identifiers of the 202 and then queries the job of the same service. The external buildId is in build.json, while buildId in result.json is the number in Pointer.
- Connection failures, 408, 429 and 5xx are retried three times at most in total. If you got no acceptance, run upload again with the original configuration and directory. On 401, 403 and 409, check authorization or build conflicts first.
- If it times out after acceptance, continue with the identity of the original token and the jobId. 404 / 405 / 501 are recorded as poll_unavailable, which can mean an old service or an invisible job. The last known state is kept. failed is always shown as ingest_failed, without printing server text or arbitrary error codes. completed only means that the import finished. Success returns 0, and a result with a reason returns 1.
- Run `python3 -B -m unittest -v` in an isolated copy. The mock listens only on a random local port. The tests replace the HTTPS connection and cdxgen, and do not cover TLS, real generation or Pointer authorization.

## Artifacts and deployment

For builds without containers, use artifactType (jar, war, archive, package, binary) and artifactDigest in build instead of imageDigest. A trusted build step computes the SHA-256 of the file actually delivered and writes it as sha256: followed by 64 lowercase hexadecimal digits. Containers can keep imageDigest or use the type image. If you write both, they must agree.

Run this only after CD succeeds. Prepare a cd.json with schemaVersion, api, serviceId, environment and cdTokenEnv (the name of the environment variable with the CD credential of the service and environment). Put the deployment.json from a trusted upstream into a separate directory for each deployment, in the original request format of DeploymentEvent or DeploymentSnapshot in OpenAPI. Run one of the two, depending on the actual evidence.

```sh
python3 -I -B pointer.py event cd.json rollout-42
python3 -I -B pointer.py snapshot cd.json observation-43
```

deployedAt goes into the event or each snapshot member. Leave it out if unknown. Set complete=true only if all versions and counts are covered. Keep the original file and result.json, and replay with the original content and identifier. reported means that the report was received. If state is partial or unconfirmed, it still needs checking.

## Containers and Husky

Build the images in an approved build area. cli pins the digest of its Python base and serves validation, reuse and separate upload. generator also needs the Alpine package repository and npm. Pin a snapshot of the internal repository, record the final image digest after the build and preload it on the Runner. generator cannot be built from scratch offline. Put a clean copy and an out directory writable by UID 65534 only in the dedicated docker/cli/ directory.

```sh
docker build --target cli -t pointer-cli:1 .
docker build --target generator -t pointer-generator:1 .
# Under docker/cli/, put the four stacks and configurations in input/
for stack in spring vue node go; do
  config=config.$stack.json
  if [ "$stack" = spring ]; then config=config.example.yaml; fi
  docker run --rm --pull=never --network=none --read-only \
    -v "$PWD/input:/in:ro" -v "$PWD/out:/out" pointer-cli:1 \
    prepare "/in/$config" "/out/$stack"
done
```

To generate in a container, use pointer-generator:1, a new out and the scan inputs above. For Go, add `-v "$PWD/modules:/modules:ro" -e GOMODCACHE=/modules`. For uploads, use the cli image, an approved network, the trusted configuration and the original output. Inject the credential through the environment and never put its value in argv.

### Checks H1–H7

Checked statically against `docs/api/plugin-pipelines.md` and `internal/pluginrunner/{docker,proxy,types}.go` of Husky `baf8ac1`. Containers run as UID 65534 with `--network=none`. The Delivery of the proxy contains only identifiers, an alias and an action. plugin.yaml only prepares attachments. Replace img-pointer with the image ID approved in your workspace. Live trials, pipeline authorization and the extensions below still need separate verification.

| Capability | Current setting and limits |
|---|---|
| H1 | Set pipeline.succeeded and onError=continue in the pipeline. Bind CD separately to deployment.succeeded. Retry from the plugin history and do not deploy again. |
| H2 | artifacts required. Put config.json and its source subdirectory at the root of /husky/artifacts, with files of the same build. Each service has its own attachments and step. Output the three JSON files in /husky/output/ci. Prefer cli and existing SBOMs. If the Go cache is needed, generate outside first. |
| H3 | Husky has source evidence but does not guarantee that all of it is injected. A trusted build step fixes the SHA, version, build name and artifact digest. After download, verify again with trusted upstream settings. Do not trust the configuration inside the attachments. |
| H4 | The container has network=none, and the proxy only POSTs identifiers. A separate authorized job downloads the attachments and runs upload. Sending files or deployment JSON directly and returning HTTP details need an extension of Husky. |
| H5 | The proxy has aliases for version, destination and action, but does not inject CLI secrets. Separate jobs bind tokenEnv and cdTokenEnv per service and environment, and read them again after rotation. |
| H6 | An external CD provides deployment.json and runs event or snapshot. A success event is not enough to infer the full set, and unknown times are not filled in. |
| H7 | Keep the declared output, the responses of the separate job, the original configuration and the trusted digests. Replay with the original key or snapshotId, and poll first if it was accepted. Generating again can change the digest. |
