# Development

Building, testing and releasing meles. How it works inside is described in
[architecture.md](architecture.md).

## Requirements

- Go (see `go.mod`), no CGO
- a running clamd for the integration tests and the selftest, e.g.
  `apt install clamav-daemon`
- no Docker for meles itself: its image is built with
  [ko](https://ko.build), the operator tests run against envtest's API
  server and etcd, and test images come from an in-memory registry. Only
  the mirror's cvdupdate image (`images/mirror`, `make image-mirror`) and
  the clamd image (`images/clamd`, `make image-clamd`) are built with
  Docker.

## Make targets

```sh
make build              # bin/meles
make test               # unit tests (race detector)
make fuzz               # the layer extractor, 1 minute per target (FUZZTIME=5m)
make test-integration   # against a real clamd (CLAMD=unix:///run/clamav/clamd.ctl)
make test-reload        # reload tests of clamd-proxy against a clamd of their own in Docker
make test-envtest       # operator and cluster-report tests against a real API server and etcd (downloads them)
make test-rules         # the chart's Prometheus alerts with promtool (PROMTOOL=<path>)
make generate           # deepcopy functions and the CRD after changing api/v1alpha1
make lint               # gofmt and go vet
make selftest           # EICAR test images against $(CLAMD)
make run-server         # web UI on http://127.0.0.1:8080, database meles.db
make image              # build and push the multi-arch image with ko
make image-tarball      # build the image into dist/meles.tar, no push
make image-mirror       # the mirror's cvdupdate image, meles-mirror:dev (Docker)
make image-clamd        # the clamd image, meles-clamd:dev (Docker, this platform)
```

## Tests

- **Unit tests** are table tests. The engine is replaced by
  `internal/engine/fake`, which can report signatures, refuse sizes and hold
  scans (to test queues and timeouts).
- **Integration tests** carry the build tag `integration` and run against
  the clamd in `MELES_TEST_CLAMD` (`make test-integration` sets it from
  `CLAMD`). There is no testcontainers: clamd runs separately, for example
  with Docker. `MELES_TEST_YARA=1` also checks the chart's YARA rules, which
  the clamd must have loaded.
- **Reload tests** of the clamd-proxy (`make test-reload`) need a clamd
  whose database directory they write: `hack/ci/reload-clamd.sh` starts one
  in Docker as the calling user, with a database of test signatures only.
  Its daily database is an unsigned `daily.cud` (clamd checks the signature
  of `.cvd` files), so that `VERSION` carries a daily version as in
  production. CI runs them in the selftest job.
- **A minimal clamd**: `hack/ci/mini-clamd.sh <dir> [port]` writes a
  database with only an EICAR hash signature and the chart's YARA rules, and
  a `clamd.conf` for TCP. It starts in seconds and is enough for the
  selftest and the integration tests; CI runs it in the chart's ClamAV
  image (`clamd --config-file=<dir>/clamd.conf`).
- **envtest**: `internal/operator` and `internal/server` start a real API
  server and etcd (`KUBEBUILDER_ASSETS`, set by `make test-envtest`;
  Kubernetes version in `ENVTEST_K8S`). Without it these tests are skipped by
  `make test`. CI runs them.
- **Alert rules**: `make test-rules` renders the chart's PrometheusRule and
  runs `promtool check rules` and the unit tests in
  `hack/rules/rules_test.yaml`. CI runs it in its own job with helm and
  promtool from their releases, pinned by version and sha256 in
  `.github/workflows/ci.yml`; update both there together.

### EICAR

EICAR test files are generated at runtime and never stored in the
repository; they would trigger scanners on developer machines and in CI.
`internal/testimage` builds test images (clean, EICAR present, EICAR deleted
by a whiteout, optionally behind basic auth) and serves them from an
in-memory registry. To try the UI with them:

```sh
go run ./hack/testregistry &      # EICAR test images on 127.0.0.1:5055
bin/meles server --insecure-registry --allow-any-registry-address --db demo.db
# then scan 127.0.0.1:5055/selftest/eicar-whiteout:latest
```

The server and the operator refuse registries on loopback and private
addresses (see [Security model](architecture.md#security-model));
`--allow-any-registry-address` lifts that for a local test like this one.

## Repository layout

```
api/v1alpha1/           CRD types (MalwareReport, ignore rules, group meles.io)
cmd/meles/              main and cobra commands
internal/source/        image sources (registry), platform filter
internal/extract/       reading layers, whiteouts, limits
internal/engine/        engine interface; clamd/, fake/
internal/clamdproxy/    clamd-proxy: TLS, token, command filter
internal/mirror/        meles mirror: HTTP server for the database mirror
internal/scan/          scanner: pipeline, layer cache, report types, ignore application
internal/ignore/        ignore rules
internal/report/        CLI output: table, json
internal/store/         SQLite: scans, runs, findings, cluster history
internal/runner/        queue and workers for the server's runs
internal/schedule/      cron schedules
internal/server/        web UI (web/templates, web/static) and JSON API
internal/operator/      operator: pods, workloads, scan queue, reports, pruning
internal/harbor/        Harbor scanner adapter
internal/yararules/     index of the default YARA rules (author, license), generated
internal/testimage/     EICAR test images, in-memory registry
hack/testregistry/      test images on a fixed port (UI demo)
hack/yaraindex/         generator of internal/yararules/index.json
hack/yara/              ClamAV load check of YARA rules (CI)
charts/meles/           Helm chart; crds/ is generated; rules/ holds the default YARA rules
images/mirror/          the mirror's cvdupdate image: Dockerfile, update loop, requirements
```

## Conventions

- Code, comments, commit messages and documentation in English.
- [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`,
  `fix:`, `docs:` ...): the changelog is made from them. Versions follow
  SemVer.
- Wrap errors with context (`fmt.Errorf("pull %s: %w", ref, err)`); no
  panics in library code.
- Logging with `log/slog`, structured. Scan results go to stdout, logs to
  stderr.
- Unpacking is security code: check paths against traversal, keep the limits
  for total size, file size and number of files, never require root.

## CRDs

After changing `api/v1alpha1` run `make generate`; it writes the deepcopy
functions and `charts/meles/crds/`. Helm installs CRDs with the chart but
never updates them, so after an upgrade:

```sh
kubectl apply -f charts/meles/crds/
```

## YARA rules

The default rules live in `charts/meles/rules/` (selection and licenses in
its README). After changing them:

```sh
go generate ./internal/yararules                    # rule index embedded in meles
hack/yara/check-clamav.sh charts/meles/rules/*.yar  # every rule loads in ClamAV (needs clamscan)
hack/yara/check-yarax.sh yr charts/meles/rules/*.yar  # compiles in YARA-X (warnings allowed)
```

CI runs all three (the ClamAV check with `clamscan` from the same Alpine
release as `meles-clamd`, which has no clamscan).

## Images and releases

Releases are built by `.github/workflows/release.yml` on GitHub Actions.
Pushing a tag `vX.Y.Z` (or `vX.Y.Z-rc.N`, a pre-release that does not move
`latest`) runs, in this order:

1. ko builds the image for linux/amd64 and linux/arm64 on
   `cgr.dev/chainguard/static` (non-root, with an SPDX SBOM attached) and
   pushes `ghcr.io/movray/meles:X.Y.Z`; docker buildx builds the mirror's
   cvdupdate image from `images/mirror` and the clamd image from
   `images/clamd` (ClamAV from the Alpine packages; both for linux/amd64 and
   linux/arm64 without emulation), and oras pushes them as
   `ghcr.io/movray/meles-mirror:X.Y.Z` and `ghcr.io/movray/meles-clamd:X.Y.Z`;
2. helm packages the chart with version and `appVersion` `X.Y.Z` and pushes
   it to `oci://ghcr.io/movray/charts/meles`;
3. images and chart are signed with cosign (keyless) and get build
   provenance from `actions/attest-build-provenance`;
   `charts/artifacthub-repo.yml` is pushed next to the chart as the tag
   `artifacthub.io` (Artifact Hub's Verified Publisher; Artifact Hub shows
   the chart's own `README.md` and the `artifacthub.io/*` annotations in
   `Chart.yaml`);
4. GoReleaser (`.goreleaser.yaml`) builds the binaries (linux/darwin,
   amd64/arm64) and creates the GitHub release: the section `## vX.Y.Z` of
   `CHANGELOG.md` (upgrade notes, security fixes) on top, the changelog
   from the Conventional Commits below; the binaries get build provenance
   as well, which is also attached to the release as
   `meles_X.Y.Z.intoto.jsonl`.

Write the `CHANGELOG.md` section before tagging: a final release without
one fails before anything is published. Pre-releases may leave it out.

Before anything is published, `hack/ci/self-scan.sh` scans all three images from
local OCI layouts: meles with clamd, the full signature database and the
chart's YARA rules on all platforms, Trivy for fixed vulnerabilities of
severity HIGH or CRITICAL on linux/amd64. A finding, a skipped file or an
error stops the release. The published meles image is built again and must
have the digest of the scanned one; the mirror and clamd images are pushed
from the scanned layouts themselves. Each run, the dry run as well, downloads the
signature database from Cisco Talos, so do not start it in a loop.

Image and chart come first, so a release never names an image that does not
exist. Started by hand (Actions → release → Run workflow), the workflow
builds everything and publishes nothing: a dry run before tagging, which
also prints the topmost `CHANGELOG.md` section as the release notes. The
release build uses the latest patch release of the Go version in `go.mod`.

After the release, set `version` and `appVersion` in
`charts/meles/Chart.yaml` to the released version in a commit
`chore(chart): appVersion X.Y.Z` (left out of the changelog). The chart in
a checkout of `main` then installs the latest published image; before that
commit, it points to the previous release.

For a final release (not a pre-release), also update the version in the
copy-and-paste examples of `README.md` and `docs/getting-started.md` (TL;DR,
Install, the CI example, the `helm` commands) in a commit
`docs: install examples for X.Y.Z`. To find them:

```sh
git grep -n -F '0.1.0' -- README.md docs/getting-started.md   # the previous version
```

`make image` builds and pushes the same image by hand to `KO_DOCKER_REPO`,
e.g. for a test registry. Build from a clean checkout so that the version is
not `-dirty`.
