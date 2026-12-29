# Changelog

Notable changes and upgrade notes. The full list of commits is in each
[GitHub release](https://github.com/movray/meles/releases).

## v0.10.1

Maintenance release: fixed vulnerabilities in the `meles-mirror` image and
a fix for scans through a pull-through cache.

### Upgrade

Nothing to do. To build meles from source, Go 1.27 is now needed.

### Fixed

- The `meles-mirror` image is rebuilt on the current
  `cgr.dev/chainguard/python` base, which fixes CVE-2026-145112 and
  CVE-2026-146837 in glibc and CVE-2026-147483 and CVE-2026-19552 in
  Python (all of severity medium).
- A layer download that is cut off during a long scan is now also resumed
  if the registry sent no `Content-Length`, as a pull-through cache such as
  Harbor's does for a layer it does not hold yet. Before, the scan ended
  with an error.

### Changed

- meles is built with Go 1.27.

## v0.10.0

Packages and compressed files whose content clamd does not see are
unpacked: Debian, RPM and PHAR packages, static libraries, AppImages, and
files compressed with zstd, lz4 or lzma. Encrypted archives and files
meles recognises but does not unpack (UPX-packed ELF files, makeself
archives, zip archives with zstd, xz or PPMd entries, lzop, lzip and
`.Z` files) are reported as skipped instead of passing as clean.

### Upgrade

- No CRD changed. The chart sets `AlertEncrypted yes` in clamd's
  configuration, so the clamd pods restart once on upgrade.
- With the CLI and a clamd of your own, set `AlertEncrypted yes` in its
  `clamd.conf` as well: without it clamd answers OK for an encrypted
  archive it could not look into.
- **Results change**, also for images scanned before:
  - Images that carry such packages or compressed files could be `Clean`
    in v0.9.0 although clamd had not seen their content. Their files are
    now scanned one by one, so such an image can turn `Infected`. One
    meles cannot read through (broken, cut off, over a limit) is reported
    as skipped, so the image turns `Incomplete`.
  - Images with encrypted archives, UPX-packed ELF files, makeself
    archives, zip archives with entries compressed by zstd, xz or PPMd,
    or lzop, lzip or `.Z` files turn `Incomplete`. Check those files and
    add ignore rules for the ones you trust, by `sha256`; the new
    signatures are listed below.
  - With unpacking turned off (`--max-spool-size 0`,
    `scan.spool.maxSize: "0"`), packages and compressed files are reported
    as skipped, like images, never clean.
- Scans do more work: static libraries and packages are scanned as a
  whole and member by member, and archives use the spool volume
  (`scan.spool.*`) like images. Compressed files are decompressed as a
  stream without it.

### Added

- Files compressed with zstd, lz4 (also the kernel's legacy format) or
  lzma are decompressed: a tar archive in them file by file, as
  `/opt/pkg.tar.zst!/usr/bin/tool`, anything else as one file
  (`/doc/notes.txt.zst!`), with the limits of unpacked images and up to
  two levels deep. An image in such a wrapper is unpacked as an image.
- ar archives are unpacked with a small reader of meles' own (fuzzed):
  static libraries as `/usr/lib/libfoo.a!/foo.o`, and Debian packages
  with the files of their control and data archives, as
  `/pkgs/tool.deb!/data.tar.xz!/usr/bin/tool`.
- RPM packages are unpacked: the lead and headers are skipped by their
  length fields, the payload (gzip, xz, zstd, bzip2, lzma or none) is
  read with the cpio reader of the initramfs, as
  `/pkgs/tool.rpm!/usr/bin/tool`.
- PHAR archives in the native format, such as `composer.phar`, are
  unpacked with a reader of meles' own (fuzzed), also files compressed
  with gzip or bzip2, as `/usr/local/bin/tool.phar!/src/Tool.php`.
- AppImages (type 2) are unpacked: the runtime ELF is scanned as
  `/opt/tool.AppImage!/(runtime)`, the squashfs image after it file by
  file.
- Archives are scanned as a whole before their members, which covers
  what is in no member, such as the scriptlets in the header of an RPM
  package.
- New signatures of skipped files, for ignore rules:
  `Heuristics.Encrypted.*` (from clamd), `meles.Unsupported.Compression`,
  `meles.Unsupported.Archive`, `meles.Unsupported.Packed`,
  `meles.Unsupported.SelfExtracting`, `meles.Unsupported.ZipMethod`.

### Fixed

- Encrypted archives (zip, 7z, rar) passed as clean: clamd answers OK for
  them unless `AlertEncrypted` is set. They are now reported as skipped.
- An initramfs compressed with lz4 or lzma is unpacked instead of
  reported as skipped, and filesystem images in these wrappers are
  recognised.

### Dependencies

- pierrec/lz4 is now a direct dependency (it was one of go-diskfs); no
  new modules.

## v0.9.0

EROFS images and initramfs archives are unpacked, squashfs images with
lz4 compression are read, and an image inside an unpacked image is
unpacked too, such as the root filesystem image in an initramfs.

### Upgrade

- Nothing to apply: no CRD or chart value changed.
- **Results change**, also for images scanned before:
  - Images that carry an EROFS image, a squashfs image with lz4
    compression, or an image inside an unpacked image were `Incomplete`
    in v0.8.0. They now get a verdict on the files inside: `Clean`, or
    `Infected` if a file inside matches a signature. With the scan gate in
    `enforce` mode, pods that were held only because of such an image are
    released once their image is rescanned with v0.9.0.
  - Images that carry an initramfs (`/boot/initrd.img`, the initrd layer
    of an OS image) could be `Clean` in v0.8.0 although clamd had not
    looked into the compressed main archive after an early cpio with CPU
    microcode. Their files are now scanned one by one, so such an image
    can turn `Infected`. An initramfs meles cannot read through (lz4 or
    lzma compression, data after a compressed archive, a cut-off archive)
    is reported as skipped, so such an image turns `Incomplete`.
  - Initramfs archives and EROFS images use the spool volume
    (`scan.spool.*`), like the other unpacked images.
  - Ignore rules on the `sha256` of an EROFS or lz4 squashfs image, added
    for v0.7.0 or v0.8.0, are no longer needed once it is unpacked; they
    do not cover a finding inside it, which carries the `sha256` of the
    file inside. Remove them.

### Added

- initramfs archives are unpacked: all cpio archives in the newc format,
  each possibly compressed with gzip, xz, zstd or bzip2, also the
  compressed main archive after an early cpio, which clamd does not look
  into. Their files are reported as `/boot/initrd.img!/usr/bin/sh`.
  `--max-layer-size` also bounds the bytes decompressed (#50, by Fabian
  Ruff).
- EROFS images are unpacked with go-diskfs, uncompressed or compressed
  with lz4 or MicroLZMA (#52, by Fabian Ruff).
- An image inside an unpacked image is unpacked too, as
  `/boot/initrd.img!/root.img!/etc/shadow`. `--max-files` and
  `--max-layer-size` count over the image in the layer and the images in
  it together. An image a third level down is scanned as a whole and
  reported as skipped (#53, by Fabian Ruff).

### Fixed

- squashfs images with lz4 compression are read: go-diskfs now reads the
  LZ4 blocks that mksquashfs writes instead of LZ4 frames (#55).

### Known limitations

- EROFS compressed with zstd or deflate, or with partial compressed
  references (`mkfs.erofs -Ededupe`), is scanned as a whole and reported
  as skipped.
- An initramfs compressed with lz4 or lzma is scanned as a whole and
  reported as skipped.

### Dependencies

- go-diskfs at an untagged commit of its main branch (moves to the next
  tag), pierrec/lz4 4.1.35 (4.1.26 was retracted), klauspost/compress
  1.21.0, Kubernetes client libraries 0.37.4; chainguard/python and idna
  3.22 in the mirror image; GitHub Actions.

## v0.8.0

ext4 and FAT images and disks with a GPT or MBR partition table inside an
image are unpacked and their files scanned one by one, like squashfs
images since v0.7.0. No new dependency: the readers come from go-diskfs,
which meles already uses for squashfs.

### Upgrade

- Nothing to apply: no CRD or chart value changed.
- **Results change**, also for images scanned before:
  - Images that carry an ext4 or FAT image or a partitioned disk (VM
    disks, boot images) were `Incomplete` in v0.7.0. They now get a
    verdict on the files inside: `Clean`, or `Infected` if a file inside
    matches a signature. With the scan gate in `enforce` mode, pods that
    were held only because of such an image are released once their image
    is rescanned with v0.8.0.
  - The files of these images use the spool volume (`scan.spool.*`): a
    large disk image that does not fit is reported as skipped
    (`meles.Limits.MaxSpoolSize`), as before for squashfs.
  - Ignore rules on the `sha256` of such an image, added for v0.7.0, are
    no longer needed once it is unpacked; they do not cover a finding
    inside it, which carries the `sha256` of the file inside. Remove them.

### Added

- ext4 and FAT12/16/32 images and GPT and MBR disks are unpacked. On a
  disk, the filesystem of each partition is unpacked as
  `/vm/disk.img!p1/etc/shadow`. A partition without a filesystem meles
  reads (a boot loader, swap) is scanned as a whole; a partition with a
  recognised format meles does not unpack (XFS, btrfs, ...) is scanned as
  a whole and reported as skipped. The bytes outside all partitions, which
  no filesystem shows but the image ships, are scanned too: the boot area
  as `/vm/disk.img!/(boot area)`, each gap after the first partition
  (alignment, free space, the backup GPT) as
  `/vm/disk.img!/(gap at <offset>)`, trimmed to the span that is not zero.
  `--max-files` and `--max-layer-size` count over all partitions of a
  disk (#47).

### Known limitations

- ext4 is read only with metadata checksums, the mke2fs default since
  2016. ext2, ext3 and older ext4 images are scanned as a whole and
  reported as skipped.
- squashfs with lz4 compression is still reported as skipped; the fix is
  proposed upstream in go-diskfs (diskfs/go-diskfs#476).
- EROFS, XFS, btrfs, qcow2 and the other recognised formats stay
  recognised only.

## v0.7.0

OCI artifacts other than images (Helm charts, attestations, OS images)
are scanned, so is the config blob of every image, and filesystem and disk
images inside an image are no longer passed as clean: squashfs images are
unpacked and their files scanned, the other formats are reported as
skipped.

### Upgrade

- Apply `charts/meles/crds/` before `helm upgrade` (Helm does not update
  CRDs); only descriptions changed.
- The server, the operator and the Harbor adapter get a new volume at
  `/spool` for unpacking squashfs images: an emptyDir with
  `scan.spool.sizeLimit` (default `5Gi`), or a generic ephemeral volume
  with `scan.spool.ephemeralVolume.size` and `.storageClassName` on nodes
  with little local disk. `scan.spool.maxSize: "0"` turns unpacking off.
- **Results change**, also for images scanned before:
  - Images that carry a filesystem or disk image (KubeVirt containerDisks,
    VM disks, boot images) are `Incomplete` instead of `Clean`, unless the
    image is squashfs and is unpacked. Accept trusted ones with an ignore
    rule on their `sha256`. With the scan gate in `enforce` mode, such pods
    are held until then.
  - OCI artifacts that ended in an error (Helm charts, BuildKit
    attestations, artifacts without `rootfs.diff_ids`) now get a verdict.
  - Every platform counts one more file, the config, and a finding in it
    has layer `0` and the path `/(config)` (`config` in the table, SARIF,
    Harbor and the web UI).

### Added

- OCI artifacts: layers without `rootfs.diff_ids` are identified by their
  verified blob digest; a layer that is no tar archive is scanned as one
  file at `/(layer content)`. A layer is walked as tar if its media type
  says so or its content starts with a tar header (#38, by Fabian Ruff).
- The config blob of every image and artifact is scanned as one file; it
  is parsed only if its media type is an image config, so an artifact
  config need not be JSON (#40).
- Filesystem and disk images are recognised by their magic numbers, as
  files in a layer and as layers, also inside gzip, xz, zstd or bzip2:
  squashfs, EROFS, cramfs, ext2/3/4, XFS, btrfs, ReiserFS, NTFS, FAT,
  qcow2, VMDK, VHD, VHDX, VDI, Android sparse images and GPT/MBR disks.
  clamd unpacks none of them (checked with ClamAV 1.4.7). Their raw bytes
  are still scanned, and they are reported as skipped
  (`meles.Unsupported.FilesystemImage`). ISO 9660, which clamd reads, is
  not reported (#42).
- squashfs images are unpacked with go-diskfs and their files scanned one
  by one, reported as `/vm/rootfs.sqsh!/etc/shadow`, also when the image
  is larger than `--max-file-size`. New flags `--spool-dir` and
  `--max-spool-size` (default `4G`); an image that does not fit is
  reported as skipped (`meles.Limits.MaxSpoolSize`). squashfs with lz4 is
  not read yet and reported as skipped (#43).
- The Harbor adapter reports the engine and signature version on every
  report, also a clean one (#36, by Fabian Ruff).

### Fixed

- Built with Go 1.26.12 and `golang.org/x/net` 0.64.0, as v0.6.1.

## v0.6.1

Security release: no new features, no change in behaviour.

### Upgrade

Nothing to do.

### Fixed

- Built with Go 1.26.12 and `golang.org/x/net` 0.64.0, which fix
  CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049 and
  CVE-2026-97053 in the binaries and the `meles` image.
- The `meles-mirror` image is rebuilt on the current
  `cgr.dev/chainguard/python` base, and `meles-clamd` with the current
  Alpine packages.

## v0.6.0

clamd runs on arm64, every pod of the chart meets the `restricted` Pod
Security level, the rules hash in `VERSION` names the rules clamd has
loaded, and ignore rules without `sha256` need evidence.

### Upgrade

- Apply `charts/meles/crds/` before `helm upgrade` (Helm does not update
  CRDs); only descriptions changed.
- `meles-clamd` is now built from the Alpine Linux packages for amd64 and
  arm64 (ClamAV 1.4.7 as before) and runs as user 65532. If you run clamd
  on arm64 with `clamd.image.repository=clamav/clamav-debian`, remove that
  override (and `clamd.image.tag`).
- The clamd pod no longer runs the image's `/init`: an init container
  `freshclam-init` fetches the first database, then `clamd` and
  `freshclam` run as containers of their own. Another `clamd.image` must
  have `clamd`, `freshclam`, `clamdscan` and `sh` and run them as a user
  other than root; the official `clamav/clamav` images are not tested in
  this setup.
- `clamd.waitForMirror` is gone: `freshclam-init` waits for the mirror
  itself, with the clamd image; busybox is no longer pulled.
- `clamd.freshclam.resources` (default: request 64Mi, limit 1536Mi) is
  new: freshclam loads each new database once to test it, which needed
  about 700 MiB in a test. `clamd.resources` is for clamd alone now.
- The namespace can use `pod-security.kubernetes.io/enforce=restricted`
  instead of `baseline`.
- `imagePullSecrets` now also apply to the clamd pod without
  `clamd.auth`.
- **Ignore rules without `sha256` need `evidence`**, as announced in v0.5.0.
  Before upgrading, look for the warning "has neither sha256 nor evidence"
  under `status.warnings` of your `MalwareIgnore` and
  `ClusterMalwareIgnore` objects (or on stderr for `--ignorefile`) and add
  evidence or `sha256`. After the upgrade such a rule is listed under
  `status.problems` and no longer applied: what it ignored counts again,
  and with the scan gate on, pods with those findings are held. An ignore
  file with such a rule fails with exit code 2.
- This includes `harborAdapter.ignoreRules`: the chart passes them to the
  Harbor adapter as an ignore file, and with such a rule the new adapter
  does not start (`CrashLoopBackOff`; the old pod keeps serving until the
  new one is ready). Check these rules too before upgrading.

### Changed

- New `meles-clamd` image: ClamAV from the Alpine 3.25 packages on a
  minimal root file system, linux/amd64 and linux/arm64, installed by apk
  on the build machine without emulation. With its own `clamd.conf` and
  `freshclam.conf`, it also runs on its own (see `images/clamd/README.md`).
- The clamd pod: all containers as user 65532 with a read-only root
  file system and no capabilities; probes with `clamdscan --ping` over
  clamd's local socket.
- Releases scan every platform of every image with Trivy (before: amd64
  only) and fail if Trivy recognises no operating system in an image,
  which would let it pass without checking any package.
- Releases run the selftest and the reload tests of the clamd image on an
  arm64 runner before anything is published; CI tests the image built
  from `images/clamd` instead of the official ClamAV image.
- The release workflow scans with Trivy 0.77.0 (was 0.76.1).
- The rules hash in `VERSION` names the YARA rules clamd has loaded, no
  longer the rule files on disk: the mirror serves a generated canary rule
  `meles-canary.yar`, freshclam fetches it last, and the clamd-proxy reads
  the hash from the canary clamd reports for a marker scan. While clamd
  reloads after a rule change (up to about a minute), results are no
  longer filed under rules they were not scanned with. The hash is
  computed as before, so the upgrade does not rescan everything.
  `meles-canary.yar` is reserved in `yara.extra`.
- Thanks to @databus23 for the arm64 groundwork in #17.

## v0.5.2

clamd no longer keeps an old signature database after a restart.

### Upgrade

Nothing to do: the fix is in the clamd-proxy sidecar and on by default.
With `clamd.auth.enabled: false` there is no proxy and no fix; send clamd one
`RELOAD` after each start yourself, or upgrade ClamAV once it contains the
fix (Cisco-Talos/clamav#1965).

### Fixed

- clamd could keep an old signature database after a restart: when
  freshclam replaced a database while clamd was still loading, clamd never
  loaded the new one until the next update, while the YARA rules hash in
  `VERSION` already named the new rules, so reports could name rules they
  were not scanned with. This happens when the clamd container restarts in
  a running pod and an update is due, for example after a node was off.
  The clamd-proxy now makes clamd reload its database each time clamd
  becomes reachable (`--reload-on-start`, on by default). It costs one
  extra reload, with its memory peak, per start of clamd.

## v0.5.1

clamd runs in an image of its own without known fixable vulnerabilities,
and the chart works on arm64 nodes with the Debian-based ClamAV image.

### Upgrade

- clamd now runs `ghcr.io/movray/meles-clamd`, its tag follows the chart's
  `appVersion`. If you set `clamd.image.repository` (for example to
  `clamav/clamav-debian`), set `clamd.image.tag` as well, e.g. `"1.4"`:
  otherwise the chart's version is used as the tag of your image.
- The `wait-for-mirror` init container of clamd now uses `busybox:1` instead
  of the clamd image. If you pull images from a private registry only,
  mirror busybox too and set `clamd.waitForMirror.image`.

### Changed

- `images/clamd/README.md` lists the licenses in `meles-clamd` and where
  to find the source code of its GPL software, with a written offer to
  provide it on request.
- New image `meles-clamd` for the clamd workers: the official
  `clamav/clamav:1.4_base` image (ClamAV 1.4.7, without signature
  database) with its Alpine packages upgraded. The official image of
  2026-11-30 contains busybox and OpenSSL versions with known fixed
  vulnerabilities (CVE-2026-140044, CVE-2026-107494, CVE-2026-124709). It
  is built, scanned and signed with each release, like `meles-mirror`, and
  linux/amd64 only like its base. `clamd.image.digest` pins it.
- `meles-mirror` is built on the current Chainguard Python image (OpenSSL
  4.0.4: CVE-2026-107494, CVE-2026-124709).

### Fixed

- The chart works with the Debian-based ClamAV image, which also runs on
  arm64: the `wait-for-mirror` init container no longer needs `wget` in the
  clamd image (#17, thanks to @databus23).

### Dependencies

- Kubernetes client libraries 0.37.3, modernc.org/sqlite 1.64.0;
  chainguard/python, charset-normalizer 3.5.3 and packaging 26.4 in the
  mirror image; GitHub Actions.

## v0.5.0

Ignore rules that somebody else can check: they carry evidence, and their
status shows what they ignore and warns when that changes.

### Upgrade

The CRDs change (new optional fields): apply `charts/meles/crds/` before
`helm upgrade`, as Helm does not update CRDs. Existing rules keep working.

### Added

- Ignore rules take `evidence`: facts that somebody else can check, one per
  line. They are shown in the table (number of lines), the JSON and SARIF
  output and the UI, and the UI's form has a field for them.
- A rule without `sha256` and without evidence gets a warning: on stderr
  for `--ignorefile`, under `status.warnings` of its `MalwareIgnore` or
  `ClusterMalwareIgnore`, and in the UI. Such a rule ignores whatever
  content matches it. **From v0.6.0 on, a rule without `sha256` needs
  evidence**; add it now or pin the file with `sha256`.
- An ignored entry in a `MalwareReport` names the object of its rule
  (`ignored.source`).
- The status of a `MalwareIgnore` or `ClusterMalwareIgnore` tells per rule
  what it ignores in the current reports (`status.usage`), and warns about
  rules that have ignored nothing for a week.
- A rule without `sha256` that ignores a file content it had not ignored
  before (e.g. a new image version replaced the reviewed file) gives a
  warning event `IgnoredNewContent` on its object, the metric
  `meles_operator_ignored_new_content_total` and the alert
  `MelesIgnoredNewContent`. The entry stays ignored. The rule takes effect
  at once; the warning starts after its first hour: what it ignores in that
  hour counts as the reviewed contents.
- The page Ignore rules shows what each rule ignores.

## v0.4.2

Clearer reports for images the operator cannot pull, found by following
the getting started guide on a fresh kind cluster.

### Upgrade

Nothing changes from v0.4.1. Reports that are already `Error` keep their
old message until their next retry (`operator.retryAfter`).

### Fixed

- Images that containerd imported without a name (`import-<date>`, e.g.
  kind's control plane images) were pulled from Docker Hub, and the error
  suggested a RoleBinding for pull secrets. They are now reported like
  other imported images, without a pull. With cri-dockerd, a locally built
  image (`docker://sha256:…`) gets a valid digest label.
- A registry that refuses an image without pull secrets: the error also
  names credentials that only the nodes have (kubelet credential providers
  for ECR, Artifact Registry or ACR) and `operator.registryAuthSecret`;
  for Docker Hub, that it answers the same for a repository that does not
  exist.
- Scan gate events say "1 finding" instead of "1 findings".

### Dependencies

- controller-runtime 0.25.3, klauspost/compress 1.20.5, modernc.org/sqlite
  1.63.0; chainguard/python and certifi 2026.11.20 in the mirror image;
  GitHub Actions.

## v0.4.1

The binaries and the GitHub release of v0.4.0: its release workflow
published the images and the chart, then stopped before the GitHub
release. Otherwise the same as v0.4.0; read its upgrade notes when coming
from v0.3.x.

### Upgrade

Nothing changes from v0.4.0.

### Fixed

- The release workflow releases the pushed tag, also when a pre-release
  tag sits on the same commit.

## v0.4.0

The database mirror runs on meles' own images only, without known
vulnerabilities, and the binaries come with a signed checksum file.

### Upgrade

The mirror pod restarts; the databases on its volume stay and are not
downloaded again. Changed values:

- `mirror.cvdupdate.image` is now `ghcr.io/movray/meles-mirror`, its tag
  defaults to the chart's appVersion (new optional `digest`).
- `mirror.nginx.*` is gone: the mirror's HTTP server is the meles image
  (`image.*`, `imagePullSecrets`), its resources are
  `mirror.http.resources`.
- The mirror no longer needs outbound access to PyPI.

### Changed

- New image `ghcr.io/movray/meles-mirror`: cvdupdate by Cisco Talos,
  unchanged, with its dependencies on Chainguard's Python (no shell, no
  pip), built, scanned and signed with each release like the meles image.
  It replaces `python:3.12-slim`, which installed cvdupdate from PyPI on
  every start.
- The mirror serves the databases and YARA rules with `meles mirror`, a
  small file server in the meles image, instead of nginx. It serves only
  regular files directly in the database and rules directories, with
  If-Modified-Since and Range requests for freshclam.
- cvdupdate keeps its configuration and state on the mirror's volume. A
  restart no longer forgets the cool-down after an HTTP 429 from Cisco
  Talos, and the installation keeps its UUID in cvdupdate's User-Agent.
- Releases include `checksums.txt.sigstore.json`, a keyless cosign
  signature of `checksums.txt`: the binaries can be verified with
  `cosign verify-blob` (see the README, section Install).

## v0.3.4

The Helm chart is listed on [Artifact Hub](https://artifacthub.io/packages/helm/meles/meles).

### Upgrade

Nothing changes for existing installations.

### Changed

- The chart has a README of its own and Artifact Hub metadata: links,
  screenshots, the CRDs with examples.

### Dependencies

- `click` 8.5.1 in the database mirror.

## v0.3.3

Makes the chart upgradable with `--reuse-values` again.

### Upgrade

Upgrading from 0.3.2 or older with `helm upgrade --reuse-values` works again.
Nothing else changes for existing installations.

### Fixed

- `helm upgrade --reuse-values` from an older chart left `scan.maxLayerSize`
  empty, and meles refused to start.

### Dependencies

- `modernc.org/sqlite` 1.62.0, `golang.org/x/sync` 0.25.0,
  `github.com/spf13/pflag` 1.1.0; GitHub Actions updates.

## v0.3.2

Closes three gaps that let content pass unscanned, shows incomplete runs as
such, and is the first release tested against popular and known malicious
images: see [docs/popular-images.md](docs/popular-images.md).

### Upgrade

A client of the API that treats every status other than `infected` and `error`
as clean has to learn the new status `incomplete`. Scans of images with large
archives take longer with the new limits. The operator scans its images again,
because the rules changed. With the CLI against your own clamd, add
`meles-own.yar` to clamd's database, or `meles selftest --yara` fails.

Do not upgrade this version with `helm upgrade --reuse-values`: meles does not
start then. Pass your values with `-f`.

### Security

- The server stored runs with skipped files as `clean` and showed "No malware
  found". They now have the status `incomplete` in the UI and the API, like in
  the CLI and the operator, and count as needing attention. Stored runs are
  corrected at the first start.
- Whiteout entries with content were not scanned: a file named `.wh.<name>`
  or `.wh..wh..opq` could carry malware through a scan as clean. A runtime
  never unpacks such an entry, but the image ships it. Its content is now
  scanned and a finding has the status `deleted`. The selftest has a new case
  for it, `eicar-whiteout-content`.
- Data after the end of a layer's tar archive was read but not scanned. It now
  makes the scan `Incomplete` (`meles.Unsupported.TrailingData`), and it
  counts against `--max-layer-size`.
- Sparse files could expand far beyond `--max-layer-size`, because the limit
  only counted the bytes read. It now counts what the entries declare, across
  the whole layer.
- The mirror installs cvdupdate and its dependencies with pinned hashes
  (`charts/meles/files/mirror/requirements.txt`) instead of the newest
  matching version from PyPI. Dependabot updates the file.

### Added

- Fuzz tests for the layer extractor: `make fuzz`.
- A refresh button with an interval in the header of the web UI. The browser
  remembers the interval; `Auto` refreshes while a run is active, as before.

- Chart value `scan.maxLayerSize` for `--max-layer-size`. Machine learning
  images can have layers above the default of 4G.
- YARA rules of our own in `meles-own.yar`, for xmrig-proxy, ariominer and the
  JSON configuration of XMRig and xmrig-proxy.

### Changed

- Higher default limits in the chart, because popular images stayed
  `Incomplete` with the old ones: `clamd.maxFiles` 100000 (was 10000),
  `clamd.maxScanTime` 600000 (was 120000), `clamd.maxScanSize` 2047M (in effect
  768M before). Images with large archives take up to twice as long, in the
  worst case 3.6 times, and clamd can unpack more into its ephemeral storage.

### Fixed

- A long scan could end with an error: a resumed layer download failed with
  403 once the signed CDN URL had expired, and with 401 once the token of the
  registry had. meles now asks the registry for new access.

## v0.3.1

Shows in the UI whether meles still finds what it must find.

### Upgrade

The selftest CronJob of the chart now runs daily, and the server scans the
test images every 6 hours. With `clamd.enabled=false` and a clamd without the
EICAR signature the UI shows the selftest as failed; set
`server.selftestInterval=0` then.

### Added

- The server runs the selftest every 6 hours and shows the result in the UI
  and at `/api/selftest`: clamd can answer and still have lost its signatures.
  `--selftest-interval`, chart value `server.selftestInterval`, 0 turns it off.

### Changed

- The selftest CronJob of the chart now runs daily. Set
  `selftest.suspend=true` for the old behaviour.

## v0.3.0

Makes meles easier to start with and more robust while clamd restarts.

### Upgrade

1. **`server.ingress` and `server.httpRoute` now need a login.** Without
   `server.oauth2Proxy` the chart refuses to render. If another proxy in
   front of the UI handles the login, or the UI stays on an internal network,
   set `server.allowUnauthenticated=true`.
2. **With `clamd.detectPUA` or `clamd.extraConfig` set,** all images are
   rescanned once: the signature version now carries `+config.<hash>`. With
   the default options nothing changes.

### Added

- `docs/results.md` explains the results, what `Clean` does not guarantee,
  limits and false positives. The README starts with an overview, and its
  TL;DR now covers Kubernetes with the operator.
- The release workflow scans the image with meles and Trivy before it is
  published.

### Changed

- The operator tries a scan again for almost 4 minutes if clamd fails, so a
  clamd that is starting or being replaced no longer leads to `Error` reports,
  and pods held by the scan gate are no longer released unscanned because of
  it.
- A change of `clamd.detectPUA` or `clamd.extraConfig` triggers rescans and
  reaches the layer cache.

## v0.2.0

A security release: it fixes the findings of a review of meles itself
(permissions, admission, network paths, dependencies). It has incompatible
changes; read **Upgrade** before you update.

### Upgrade

1. **Apply the CRDs first.** Helm installs CRDs but never updates them:

   ```sh
   helm pull oci://ghcr.io/movray/charts/meles --version 0.2.0 --untar
   kubectl apply --server-side --force-conflicts -f meles/crds/
   ```

2. **Scan results moved from `.report` to `.status`** of each
   MalwareReport (a status subresource). Results from 0.1.0 are dropped on
   the upgrade, and the operator scans every image in the cluster once
   more (it pulls each image again; about 45 minutes for 100 images in our
   test cluster). Meanwhile reports have no result yet; reports of
   CronJobs get one at their next run. Scripts, `kubectl` JSONPath and
   dashboards that read `.report` have to read `.status`.

3. **Images from registries on private addresses** (10/8, 172.16/12,
   192.168/16, 100.64/10, fc00::/7) are refused by the server, the operator
   and the Harbor adapter unless the registry is a configured mirror or
   proxy, the Harbor that called the adapter, or listed in
   `scan.allowPrivateRegistries` (`--allow-private-registry`). Loopback and
   link-local addresses are always refused, plain HTTP only with
   `--insecure-registry`. The CLI is unchanged.

4. **Scan gate** (only with `operator.gate.enabled`): the new
   `operator.gate.protect` is on by default. In gated namespaces:
   - `meles.io/gate: skip` needs the namespace label
     `meles.io/gate-skip=allowed`; without it, the pod is refused:

     ```sh
     kubectl label namespace <namespace> meles.io/gate-skip=allowed
     ```

   - new pods with `spec.nodeName` are refused (except from the kubelet),
   - the image of a pod can no longer be changed in place; change the
     workload instead.

   To see first what it would refuse, set
   `operator.gate.protect.validationActions: [Warn]`;
   `operator.gate.protect.enabled: false` keeps the behaviour of 0.1.0.

### Security

- **Forged scan results.** The result of a MalwareReport could be written
  by anyone with `patch` on MalwareReports, including the server for its
  rescan button, and the operator trusted existing reports, for reuse also
  those of other namespaces. Results are now in the status subresource,
  which only the operator may write.
- **Scan gate bypass by namespace members.** Anyone who could create or
  update pods in a gated namespace could let an image run unscanned: opt
  out, bind the pod to a node, remove the scheduling gate, switch to audit
  mode or change the image after the release. A ValidatingAdmissionPolicy
  (`operator.gate.protect`) refuses all of these. A pod created with the
  gate and `meles.io/gate-mode: audit` was held in audit mode in an
  `enforce` namespace; the webhook now always sets the mode of the
  namespace.
- **Server-side request forgery.** Image references from pods and UI runs
  could make meles connect to internal services or the cloud metadata
  endpoint and put the answer into reports and events. Every connection is
  now checked after the DNS lookup (redirects and token realms included),
  and error bodies are cut short.
- **Open redirect.** The back link of the ignore form accepted a tab
  (`/\t/evil.example`), which browsers turn into a link to another host.
- **HTTP/2 vulnerabilities in `golang.org/x/net`** reachable from the
  server and the registry client (GO-2026-6603, GO-2026-6610,
  GO-2026-6611, GO-2026-6612, GO-2026-6617): updated to v0.62.0.

### Other changes

- The history views bound the number of days they allocate for.
- CI runs `govulncheck` on every push, weekly and before every release; a
  known vulnerability in a code path meles reaches stops the release.
