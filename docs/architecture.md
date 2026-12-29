# Architecture

How meles works inside, how its parts fit together in a cluster, where state
lives, and why it is built this way. For using meles see the
[README](../README.md), for working on it [development.md](development.md).

## Scan pipeline

CLI, server, operator and Harbor adapter share one pipeline
(`internal/scan`):

```
image source ──▶ puller ──▶ layer extractor ──▶ layer cache ──▶ engine ──▶ report
(registry, OCI  (go-container- (one layer at a    (layer digest +  (clamd      (table, json,
 layout, docker  registry)      time, whiteouts,   engine + DB      INSTREAM)   sarif, CRD,
 save; CLI)                     limits)            version)                     Harbor)
```

- **Daemonless.** Images are pulled straight from the registry with
  [go-containerregistry](https://github.com/google/go-containerregistry);
  no Docker socket, no root. Credentials come from the Docker config, from
  pull secrets (operator) or from the request (Harbor). The CLI also reads
  local inputs (`--input`): OCI image layouts, as a directory or tar, and
  `docker save` archives of the older format. A tar is indexed once and
  read in place by offset; only a compressed tar is unpacked into a
  temporary file. A directory is opened as an `os.Root`, so symlinks cannot
  lead out of it. Layer blobs are checked against their digest while read,
  like registry blobs, because the layer cache trusts the digest.
- **Every layer on its own**, not the final filesystem. A file that a later
  layer deletes is still shipped and still found. Both whiteout kinds are
  followed: `.wh.<name>` (one file or directory) and the opaque
  `.wh..wh..opq` (a whole directory from lower layers). Each finding carries
  its layer digest, the Dockerfile instruction from the image history where
  available, and a status: `present` (visible in the final filesystem) or
  `deleted` (removed in a later layer, but shipped).
- **All platforms** of an image index by default. A layer shared by several
  platforms is scanned once. Every finding names its platform.
- **OCI artifacts** other than images, such as Helm charts and BuildKit
  attestations: tar layers are walked like image layers, any other layer
  is scanned as one file, reported at the path `/(layer content)`. A layer
  is a tar layer if its media type ends in `.tar`, `.tar+gzip`,
  `.tar+zstd`, `.tar.gzip` or `.tar.zstd` (and then fails to scan if it is
  no tar archive), or if its content starts with a valid tar header. `--max-file-size` applies to it as to a file. An
  artifact config has no `rootfs.diff_ids`, so its layers are identified
  by their blob digest alone, which is verified while read.
  Index entries with the platform `unknown` (attestations) are still
  skipped when an index is scanned; they are scanned when their own
  manifest digest is.
- **The config blob** of every image and artifact is scanned as one file,
  reported at the path `/(config)` with layer 0 (`config` in the table,
  SARIF, Harbor and the web UI). It belongs to no layer. For an image it
  is metadata, but an artifact can put anything into it, and an artifact
  without layers would otherwise be reported clean with nothing scanned.
  The config is parsed (platform, history, diffIDs) only if its media type
  is an image config (`application/vnd.oci.image.config.v1+json`,
  `application/vnd.docker.container.image.v1+json` or none); any other
  config need not be JSON. The media type is chosen by whoever builds the
  artifact, which is why every config is scanned, whatever it says. Its
  size is checked against the manifest before it is read: over
  `--max-file-size` it is skipped (the report is incomplete), over
  `--max-layer-size` the scan fails. Its result is cached like a layer's.
- **Layer cache.** Results are kept per layer digest, engine and signature
  database version; base layers are scanned once. Layers with files that
  clamd refused are not cached, so they are scanned again.
- **Filesystem and disk images** inside an image or as a layer are
  recognised by their magic numbers: squashfs, EROFS, cramfs, ext2/3/4,
  XFS, btrfs, ReiserFS, NTFS, FAT, qcow2, VMDK, VHD, VHDX, VDI, Android
  sparse images, disks with a GPT or MBR partition table and cpio archives
  in the newc format (initramfs), also inside
  gzip, xz, zstd, bzip2, lz4 or lzma (the first 72 KiB are decompressed to
  look). clamd
  reads none of them (of an initramfs, only the first cpio archive): it
  would scan such a file as one opaque blob, and a
  disk with malware in it would pass as clean. meles still sends the raw
  bytes to clamd, which finds what is stored uncompressed, and reports the
  file as skipped (`meles.Unsupported.FilesystemImage`), so the report is
  incomplete, unless meles unpacks the format (squashfs, EROFS, ext4, FAT,
  partitioned disks and initramfs, below). ISO 9660, which clamd unpacks itself, is not reported, also
  with a partition table (isohybrid). Checked with ClamAV 1.4.7 and an EICAR
  hash signature, which only matches a file clamd extracted. A wrapper whose
  dictionary or window is over 64 MiB is not looked into. Unpacking a
  format needs a stable, maintained Go library; formats without one are
  only recognised. The exception are simple formats that can be read as a
  stream from start to end, such as cpio (newc): where the libraries do not
  fit (they read only a single archive, pull in a large project or need
  random access), meles reads such a format with a small reader of its own.
  It parses only the header fields it needs, fails closed (what it cannot
  read makes the file skipped, never clean), stays within the limits
  below and has a fuzz target (`make fuzz`). Compression inside such a
  format is still decompressed by existing libraries.
- **squashfs, EROFS, ext4 and FAT images and partitioned disks (GPT, MBR)
  are unpacked** with go-diskfs (pure Go): a file in a layer or a whole
  layer (an OS image). go-diskfs reads EROFS compressed or not (lz4,
  MicroLZMA), with a compressed pcluster of at most 1 MiB that decompresses
  to at most 12 MiB, as Linux reads it; zstd, deflate and partial
  compressed references (`-Ededupe`) are not supported, so such an image is
  scanned as a whole and reported as skipped. On a disk, the filesystem of
  each partition is unpacked as
  `/vm/disk.img!p1/etc/shadow`; a partition without a filesystem meles reads
  (a boot loader, swap) is scanned as a whole; a partition with a
  recognised format meles does not unpack (XFS, btrfs, ...) is scanned as a
  whole and reported as skipped. The bytes outside all partitions are
  scanned too, since no filesystem shows them but the image ships them and
  a process can read them from the disk file: the boot area before the
  first partition as `/vm/disk.img!/(boot area)`, each gap after it
  (alignment, free space, the backup GPT) as
  `/vm/disk.img!/(gap at <offset>)`, each from its first to its last byte
  that is not zero, so that zeroed free space costs no scan and never
  exceeds `--max-file-size`.
  go-diskfs reads ext4 with metadata checksums only (the mke2fs default
  since 2016): ext2, ext3 and older ext4 are scanned as a whole and reported
  as skipped. An image needs random access, so it
  is first copied into the spool (`--spool-dir`, default `$TMPDIR`; `/spool`
  in the chart), within a budget shared by all scans of the process
  (`--max-spool-size`, default 4G; `0` turns unpacking off). Each file in it
  is scanned like a file of the layer and reported as
  `/vm/rootfs.sqsh!/etc/shadow`; it shares the layer, status and history of
  the image, so a squashfs image deleted by a later layer gives `deleted`
  findings. The image is unpacked whatever its size: only its files must be
  below `--max-file-size`, so an image over the limit is complete once its
  files are scanned. An image in it is unpacked too, such as the root
  filesystem image in an initramfs, as
  `/boot/initrd.img!/root.img!/etc/shadow`, while the spool holds both; an
  image in that one is scanned as a whole and reported as skipped.
  `--max-unpack-depth` (default 2, at most 16) raises that limit for images
  that nest deeper, such as a static library in the root filesystem image
  of an initramfs; the depth is part of the cache key. Limits:
  `--max-files` entries and `--max-layer-size` bytes of files per image in
  the layer, counted over the images in it too. An image that does not fit
  into the spool is reported as skipped (`meles.Limits.MaxSpoolSize`, not
  cached, so it is unpacked once there is room). One that cannot be read
  (broken; ext4 without metadata checksums) is scanned as
  a whole and reported as skipped. Errors and
  panics of the library are caught: they mark the image, never end the scan
  or count as clean. Spool files are removed when the image is done (on
  Linux right after they are created, so nothing is left if meles dies).
- **initramfs (cpio) archives are unpacked**, such as `/boot/initrd.img`
  in a layer or the initrd layer of an OS image. An initramfs is a sequence
  of cpio archives in the newc format, each possibly compressed with gzip,
  xz, zstd, bzip2, lz4 (also the kernel's legacy format) or lzma, with zero
  padding between them: dracut and
  mkinitramfs put an early cpio with CPU microcode before the compressed
  main archive. clamd does not look into a compressed archive that follows
  another (checked with ClamAV 1.4.7), so the files of the main archive
  would pass as clean. meles walks all of them and scans each file as
  `/boot/initrd.img!/usr/bin/sh`, through the spool and with the limits of
  the images above; `--max-layer-size` also bounds the bytes decompressed,
  with directory bodies and padding that hold no file. An .lzma segment
  has no magic number; meles checks its header field by field. One it
  cannot read through (data after a compressed archive, data that is no archive, an archive
  that is cut off) is scanned as a whole and reported as skipped.
- **Files compressed with zstd, lz4 or lzma are decompressed**, such as a
  `.tar.zst` package or a `.lzma` file. clamd decompresses gzip, xz and
  bzip2 itself, but not these (checked with ClamAV 1.4.7 and 1.5.5), so
  their content would pass as clean. meles decompresses them as a stream,
  without the spool: a tar archive in them is walked file by file as
  `/opt/pkg.tar.zst!/usr/bin/tool`, anything else is scanned as one file
  `/doc/notes.txt.zst!`, which may again be an image or compressed (up to
  `--max-unpack-depth` levels, like the images above). The compressed bytes are not sent
  to clamd: it cannot read them. The limits of the images apply: each file
  below `--max-file-size`, `--max-files` entries and `--max-layer-size`
  bytes decompressed. A file that cannot be decompressed or read through
  (broken, cut off, over a limit, nested deeper), or any such file with
  unpacking turned off (`--max-spool-size 0`), is reported as skipped
  (`meles.Unsupported.Compression`); what was scanned before stays in the
  report. An image in such a wrapper (`ext4 in zstd`) is unpacked as an
  image.
- **AppImages are unpacked**: a runtime ELF with a squashfs image after
  it (type 2, recognised by the magic in the ELF header). clamd scans
  the ELF, but does not read the squashfs. meles finds where the ELF ends,
  as the AppImage runtime computes it (after its section header table,
  its last section or segment), scans the runtime as
  `/opt/tool.AppImage!/(runtime)` and the files of the squashfs image as
  `/opt/tool.AppImage!/usr/bin/tool`, through the spool like any image.
- **ar archives and Debian packages are unpacked**: static libraries
  (`.a`) and `.deb` files. clamd opens neither (checked with ClamAV 1.4.7
  and 1.5.5): it sees the raw bytes of a static library, but not its
  objects as files, and nothing of a package, whose data archive is
  compressed. meles reads ar with a reader of its own (GNU and BSD long
  names; symbol tables are skipped), through the spool and with the
  limits of the images. The archive is scanned as a whole first, as
  before, which covers what is in no member (symbol tables, the scripts in
  the header of an RPM package); then its members are scanned as `/usr/lib/libfoo.a!/foo.o`; the
  control and data archives of a package are decompressed and their
  files scanned as `/pkgs/tool.deb!/data.tar.xz!/usr/bin/tool`. An
  archive it cannot read through, or any with unpacking turned off, is
  reported as skipped (`meles.Unsupported.Archive`).
- **RPM packages are unpacked** the same way: clamd does not open them.
  meles skips the lead and both headers by their length fields, without
  reading their tags, and walks the payload, a cpio archive compressed
  with gzip, xz, zstd, bzip2, lzma or not at all, with the cpio reader of
  the initramfs: `/pkgs/tool.rpm!/usr/bin/tool`. A payload in another
  format (packages with files of 4 GiB and more use a stripped cpio
  format) is reported as skipped.
- **PHAR archives are unpacked**, such as `composer.phar`, with a reader
  of its own for the native format: clamd does not open them (PHAR in
  the tar and zip formats it does). meles finds the end of the PHP stub,
  checks that the manifest fits together and reads each file, decompressed
  if it is compressed with gzip or bzip2, as `/usr/local/bin/tool.phar!/src/Tool.php`.
  Data the manifest does not account for (after the files, other than a
  signature; after a compressed stream) makes the archive skipped.
- **Recognised, but not unpacked**: files whose content clamd cannot see
  and meles does not unpack are scanned as a whole and reported as
  skipped, never clean: ELF files packed with UPX (clamd unpacks UPX in
  Windows executables only; `meles.Unsupported.Packed`), self-extracting
  shell archives made with makeself (`meles.Unsupported.SelfExtracting`),
  files compressed with lzop, lzip or compress (`.Z`;
  `meles.Unsupported.Compression`), and zip archives with entries
  compressed by a method clamd does not decompress, such as zstd, xz or
  PPMd (`meles.Unsupported.ZipMethod`). For the latter meles reads the
  central directory, of a streamed archive from its last 4 MiB.
- **Limits** against tar and zip bombs: total size per layer, size per file,
  number of files per layer. Paths are checked against traversal (`../`,
  absolute paths, symlinks out of the target). Files above
  `--max-file-size` are skipped and reported, never silently dropped.
- **Hashes.** Findings and skipped files carry their sha256, so that an
  ignore rule can name exactly one file content.

### clamd protocol

meles talks to clamd over its socket protocol and never links against
libclamav (GPLv2), so meles stays Apache-2.0. Each file is its own
`INSTREAM`; several requests share a connection through `IDSESSION`, and a
pool of connections scans in parallel (`--concurrency`). Files above 4 MiB
are streamed, so a large `--max-file-size` costs no memory in meles.

Sending a whole layer tarball as one stream was rejected: clamd then only
answers `stream: <Sig> FOUND` without a file name, and it runs into
`StreamMaxLength`.

### Paused downloads

meles reads a layer once, as a stream, and hands its files to clamd. While
clamd scans a large file (minutes for a big archive), meles reads nothing
from the registry. Proxies reset such a connection: ingress-nginx, the
usual way to expose Harbor, after 60 s (`send_timeout`; reproduced with a
reader pausing 45 s, which works, and 75 s, which is reset; directly against
Harbor the pause does no harm). Go reports it as `stream error …
PROTOCOL_ERROR; received from peer`.

meles therefore resumes a download that breaks off: the transport below
go-containerregistry's auth repeats the request with
`Range: bytes=<offset>-<end>` (some registries reject an open end) and
continues the body seamlessly, so the blob digest is still verified at its
end. After a redirect (e.g. to a CDN) the redirected request is resumed.
Tokens and signed CDN URLs expire during a long scan, Docker Hub's after 5
minutes and within an hour. If a resume is rejected with 401 or 403, meles asks
the registry again with a new token and follows its redirect to a new URL. A
server that ignores `Range` sends the blob whole and the bytes already read
are skipped. A pull-through cache such as Harbor's proxy cache streams a
blob it does not hold yet from the upstream registry without
`Content-Length`; such a body is resumed as well, with the size from a
`HEAD` request or, where `HEAD` is refused (signed CDN URLs), with an open
range and the size from the answer's `Content-Range`. Three attempts in a
row without new bytes end the scan with the original error. Rejected: spooling layers to disk (needs space up to
the layer size everywhere) and raising proxy timeouts (only fixes one
cluster).

### Incomplete is not clean

Any size limit can be dodged by making a file larger than it. A file that
was not scanned (meles' own limits, clamd's `StreamMaxLength`, `MaxScanSize`,
`MaxFiles`, `MaxRecursion`, `MaxScanTime`, unknown tar entry types) makes the
report incomplete. It is never reported as clean: the CLI exits with `1` by
default, the operator writes `Incomplete`, Harbor gets a `Critical` entry.
Errors are never clean either, whatever `--exit-code` says.

Skipped files have signatures like findings (`meles.Limits.MaxFileSize`,
`meles.Limits.StreamMaxLength`, `meles.Unsupported.TarEntry`, clamd's
`Heuristics.Limits.Exceeded.*` and `Heuristics.Encrypted.*`), so ignore
rules treat both alike.

### Limits in clamd

The Helm chart derives clamd's limits from a few values:

| clamd setting | Set to | Why |
|---|---|---|
| `StreamMaxLength` | `scan.maxFileSize` | the largest file meles sends |
| `MaxFileSize` | `clamd.maxScanSize` (at most 2 GiB) | it also limits content clamd unpacks from a file: random bytes in a Go binary can look like a ZIP header claiming a gigabyte |
| `MaxScanSize`, `MaxScanTime`, `MaxFiles`, `MaxRecursion` | `clamd.*` | per file including unpacked content |
| `AlertExceedsMax`, `AlertEncrypted` | `yes` | without them clamd answers OK for a file over a limit or an encrypted archive it could not look into; with them meles lists such files as skipped |
| `IdleTimeout`, `ReadTimeout` | from `clamd.maxScanTime` plus a minute | clamd closes a silent session while it still scans a large archive |

The clients' `--clamd-timeout` follows `clamd.maxScanTime` as well.

## Components in a cluster

```
Cisco Talos CDN ──▶ mirror (cvdupdate + meles mirror, once per site; YARA rules from ConfigMaps)
                       │ freshclam (PrivateMirror, DatabaseCustomURL)
                       ▼
                   clamd workers (1..n, signatures kept in memory)
                   └ clamd-proxy sidecar: TLS + token + command filter
                       ▲ INSTREAM          ▲                ▲              ▲
                       │                   │                │              │
                 meles server         meles CLI       meles operator   meles harbor-adapter
                 (web UI, schedules,  (CI jobs,       (watches pods,   (Harbor's pluggable
                  history in SQLite)   selftest)       MalwareReports)  scanner API)
```

- **Mirror.** The only component that talks to Cisco Talos, at most hourly
  (rate limits). A Deployment with two containers on one RWO volume: the
  cvdupdate loop and `meles mirror`, a file server that serves only the
  database files and the YARA rules. A CronJob next to the server would
  need RWX or the same node. cvdupdate keeps its state (the cool-down after
  an HTTP 429, the UUID in its User-Agent) on the volume.
- **Own images only.** Talos lets only freshclam and cvdupdate download
  the databases, so the mirror uses cvdupdate, unchanged, in the image
  `meles-mirror` (`images/mirror`: Chainguard's Python without shell and
  pip, built, scanned and signed with each release). The clients still get
  the signed `.cvd` and `.cdiff` files and check Talos' signatures
  themselves; a mirror that ran freshclam would hand out unsigned `.cld`
  files. The file server is meles, not nginx: a general web server would
  bring an image with its own vulnerabilities to follow. The clamd workers
  run `meles-clamd` (`images/clamd`): ClamAV from the Alpine Linux
  packages on a minimal Alpine root, without signature database, built for
  amd64 and arm64 with each release, scanned and signed like the other
  images. A fixed CVE in busybox or OpenSSL reaches it with the next build,
  not with the next build of an upstream image. The packages of each
  architecture are installed by apk on the build machine (`apk --root
  --arch`, keys from `alpine-keys`), so arm64 needs no emulation; the
  package scripts are skipped, the only one needed (busybox's applet links)
  is done by hand. The official `clamav/clamav` image was amd64 only, and
  its `/init` started as root.
- **clamd pod.** Three containers from that image and the proxy, all as
  user 65532 with a read-only root (Pod Security `restricted`): the init
  container `freshclam-init` fetches the first database (clamd does not
  start without one) and, with the mirror, waits until the mirror has it;
  then `clamd` and `freshclam --daemon` run side by side and share the
  database volume and clamd's local socket, over which freshclam's
  `NotifyClamd` makes clamd reload. The probes use `clamdscan --ping` on
  that socket. freshclam tests each new database by loading it once
  (`TestDatabases`, about 700 MiB for a few seconds), so it has a memory
  limit of its own.
- **clamd workers.** clamd needs well over 1 GB of memory with the full
  database and almost twice that during a reload, so workers run long; no
  clamd per scan. The layer cache belongs to the clients, not the workers.
- **clamd-proxy.** clamd has no authentication and accepts `SHUTDOWN` or
  `SCAN <path>` from anyone. The sidecar accepts clients over TLS, checks a
  token (`zAUTH <token>` → `AUTH OK`) and forwards only `IDSESSION`,
  `INSTREAM`, `VERSION`, `PING` and `END`. clamd itself listens on
  127.0.0.1 in its pod, so the image's probes keep working. It also
  appends a hash of the YARA rules in clamd's database directory to the
  `VERSION` reply (see [YARA rules](#yara-rules)).
- **Reload after clamd's start.** clamd takes the baseline for its
  `SelfCheck` only after its initial load (ClamAV 1.4, `clamd/clamd.c`). A
  database that freshclam replaces while clamd is starting is therefore
  never loaded, and freshclam's `NotifyClamd` finds no socket yet: clamd
  keeps the old database until the next update, while the files on disk,
  and the rules hash in `VERSION`, already show the new one. This happens
  whenever the clamd container restarts in a pod that keeps its database
  (`emptyDir`) and an update is due, for example after a node was off for a
  day. The clamd-proxy pings clamd every 2 seconds and sends `RELOAD` each
  time clamd answers again after it did not, and once when the proxy
  starts; a reload takes its baseline first. The cost is one extra reload,
  with its memory peak, per start (`--reload-on-start`, on by default).
  Reported upstream in
  [Cisco-Talos/clamav#1367](https://github.com/Cisco-Talos/clamav/issues/1367),
  fix proposed in
  [#1965](https://github.com/Cisco-Talos/clamav/pull/1965); the workaround
  can go once all clamd images the chart supports contain the fix.
- **YARA rules.** See [YARA rules](#yara-rules).
- **Server.** Server-rendered pages (`html/template`, embedded), no JS
  framework, no CDN, strict CSP; JavaScript only as an enhancement. One
  replica, because the database is SQLite on a PVC. No login of its own:
  authentication belongs in the infrastructure (oauth2-proxy sidecar in the
  chart). CSRF protection is built in.
- **Operator.** See [Operator](#operator).
- **Harbor adapter.** See [Harbor adapter](#harbor-adapter).

## YARA rules

The YARA language, executed by ClamAV's own YARA support: no second engine,
no CGO. ClamAV supports a subset (no modules, no `global` rules, strings of
at least 2 bytes); the default rules also compile in YARA-X, so that a later
switch to YARA-X (a separate process, its Go bindings need CGO) needs no
rewrite. CI checks both: ClamAV in the deployed image must load every rule
(it skips incompatible rules silently and exits 0, so the number of loaded
signatures is compared), and `yr check` must pass.

- **Selection.** A narrow, curated set (about 140 rules) from sources with a
  license that allows redistribution, aimed at containers: cryptominers,
  Linux malware, webshells, attacks on Docker and Kubernetes. Broad
  "suspicious"/hunting rules were tested against 63 images of a typical
  cluster first (no YARA false positive). Sources without a license (19 in
  YARA Forge), GPL and Elastic License sources are excluded.
- **Distribution through the mirror.** Rules in the chart
  (`charts/meles/rules/`) → ConfigMap → mirror nginx under `/rules/` →
  freshclam in every clamd pod (`DatabaseCustomURL`) → clamd reloads. Own
  rules come from further ConfigMaps (`yara.extra`). A change reaches clamd
  without a restart, with freshclam's next check.
- **Version measured by the clamd-proxy.** The proxy appends a hash of the
  `.yar` and `.yara` files in clamd's database directory to the
  signature version in the `VERSION` reply
  (`ClamAV 1.4.6/28164+rules.<hash>/…`). The chart adds `+config.<hash>` if
  `clamd.detectPUA` or `clamd.extraConfig` are set: these options change the
  verdict on files that were clean before, so they must reach the layer cache
  and the rescans like new rules. Limits stay out, because what they stop is
  reported as skipped, and with the default options the suffix is left out, so
  an upgrade does not rescan everything. Rescans and layer caches follow
  without a mechanism of their own. clamd starting with old rules is
  covered by the reload after its start (see above). If the rules cannot be read the
  proxy sends no reply rather than a version without them. Rejected: the
  hash as a value of the chart (it would exist before the rules reach
  clamd). Without the proxy new rules do not trigger rescans.
- **Rules canary: the hash of the loaded rules.** The files run ahead of
  clamd: while clamd reloads after a change (seconds to about a minute with
  the full database), they already hold the new rules, and a result filed
  under their hash would never be rescanned with them. clamd reports
  neither the rules it loaded nor the end of a reload. So `meles mirror`
  serves, next to the rules, a generated `meles-canary.yar` with one rule
  whose name carries the hash of the other rule files
  (`internal/rulescanary`), and freshclam fetches it as its last
  `DatabaseCustomURL`. The proxy scans a marker only that rule matches and
  takes the hash from the name clamd reports
  (`YARA.MELES_Canary_<hash>.UNOFFICIAL`): `VERSION` names the rules clamd
  scans with, also during a reload (cached for 2 seconds; a reload that
  ends within them only causes a rescan). The hash is computed as before,
  so with clamd and its files in step the version does not change. The
  rule matches a hex string; neither the meles binary nor the rule file
  contain its bytes, so scans of them find nothing. Canary on disk but
  none loaded (a reload pending after a start without one): no reply. A
  canary that names other rules than those on disk and is newer than them
  (a rule file failed to download): the hash of the files, with a warning;
  older than them is the usual state while freshclam fetches. No canary in
  the directory (rules from elsewhere): the hash of the files, as before,
  with a warning. Rejected: a marker per hash (the proxy would have to know
  the hash it checks for, and remember the last confirmed one across its
  restarts).
- **Attribution.** The Detection Rule License 1.1 (signature-base, SEKOIA)
  requires the rule author in every message about a match. `go generate`
  builds an index (rule → author, license, source URL) from the rules'
  meta blocks into `internal/yararules`; findings of a default rule carry it
  in every output (CLI table and JSON, MalwareReport `rule`, web UI, CSV,
  Harbor). The generator refuses rules without author, source or a known
  license.
- **PUA off.** ClamAV's `PUA.*` signatures (`clamd.detectPUA`) are off by
  default: in the same test all 17 PUA findings were false positives
  (`PUA.Win.Exploit.CVE_2012_1461-1` on every Alpine `.apk` and
  `APKINDEX.tar.gz`, which are concatenated gzip streams;
  `PUA.Win.Trojan.Xored-1` on minified JavaScript). Enabled, it would stop
  most Alpine-based images at the scan gate.

## Where state lives

Nothing that matters lives only in memory: results are in the Kubernetes API
or are requested again by Harbor. A restart costs work, not results.

| Component | Durable | In memory, lost on restart |
|---|---|---|
| Operator | `MalwareReport`s, ignore rules and the `meles.io/rescan` annotation in the Kubernetes API (etcd) | scan queue and running scans (start over; waiting pods are requested again on start), recent results (restored from the reports), layer cache, informer caches |
| Server | SQLite on a PVC: scans and schedules, runs with reports and findings, history of the cluster reports (`cluster_events`); interrupted runs are marked failed | layer cache, informer cache of the cluster reports |
| Harbor adapter | nothing | queue and finished reports (24 h; Harbor gets `404` and asks again), layer cache |
| clamd | signatures on disk, loaded on start | – |
| Mirror | signature database on its PVC | – |
| CLI | nothing | layer cache for one call |

## Operator

`meles operator` (controller-runtime, same binary) watches all pods and
scans the image of every container, init containers included, by digest.

### Reports

One `MalwareReport` (`meles.io/v1alpha1`) per workload and container in the
namespace of the app, owned by the workload: teams read their reports with
`kubectl`, and deleting a workload deletes its reports. The workload is the
pod's controller (ReplicaSet, StatefulSet, DaemonSet, Job), the CronJob of a
Job, or the pod itself. A report of a ReplicaSet records its Deployment as
`status.workload.parent`, derived from `pod-template-hash` without further
permissions, so history groups across rollouts.

The result lives in the `status` subresource, which only the operator may
write (`malwarereports/status`). The scan gate and the reuse of results
across workloads trust it, so neither the server's `patch` for the rescan
annotation nor a manifest applied by GitOps or by a user with rights on
the object may change it: the API server drops `status` from creates and
updates of the object. Reuse also compares the digest in the status, not
only the digest label, which anyone who may patch the object can change. A
report without a status (just created, or kept from a version before
0.1.1, which had the result in `.report`) counts as not scanned: the
operator scans the image again, the UI does not show it.

The API group `meles.io` is a registered domain: renaming a group breaks
installations.

### Reconcile and scan queue

Reconciling a pod is short: find the workload, look at the report, and if a
scan is due, request one. Scans run in their own queue with `--workers`
workers, so a ten-minute scan does not block new pods, deleted reports or
changed rules. Every digest is scanned once; its result is written to all
reports of that digest. Pods waiting for a running scan are reconciled again
when it finishes.

Reconciles read from the informer cache only (pods, reports, ignore rules,
nodes, jobs); only the scan workers reach the registry, clamd and, uncached,
pull secrets. Some events enqueue many pods at once: the operator's start
and a changed `ClusterMalwareIgnore` enqueue every pod of the cluster, a
changed `MalwareIgnore` those of its namespace. They go into
controller-runtime's priority queue with low priority, so new pods, pods
held by the scan gate and finished scans go first; a pod is in the queue at
most once. The periodic resync does not reach the reconciler, since pod
updates count only when the pod's image IDs change. The API server
throttles the writes with API Priority and Fairness; the client has no
limit of its own (controller-runtime's default).

- `Error` is retried after `--retry-after` (1h), `Incomplete` after
  `--retry-incomplete-after` (12h).
- A scan that failed in the engine is first tried again in place: after 15 s,
  30 s and 60 s, on top of the 30 s the clamd client retries refused
  connections, so almost 4 minutes in all. This covers a new install, where
  the operator starts before clamd, and an upgrade, where clamd is replaced
  during a scan. The whole scan starts over, because a stream that broke off
  cannot be resumed. After the last try the engine counts as down until it
  answers again, and scans fail at once: otherwise each image of a long
  outage would take 4 minutes, and pods held by the gate would wait for that
  before `--gate-fail-open` releases them. Only the operator retries; a run
  in the web UI shows the error, and the user or the next schedule repeats it.
- `Clean` and `Infected` are rescanned when engine or signature version
  changed, at most every `--rescan-interval` (24h).
- The annotation `meles.io/rescan` on a report forces a rescan.
- A deleted report is written again right away; terminating pods are skipped
  (otherwise an endless loop with the garbage collector).
- `--prune-interval` deletes reports of ReplicaSets, StatefulSets and
  DaemonSets without pods (old ReplicaSets of a Deployment). CronJobs keep
  their report between runs.
- Platforms: `--platform nodes` scans the architectures of the cluster's
  nodes; only those run here.
- Leader election: only one replica scans.

### Status and metrics

The operator serves `/metrics` (Prometheus, controller-runtime's registry)
and `/status` (JSON, `internal/opstatus`) on port 8080. Only the leader has
a queue, so the headless service `<release>-operator-metrics` resolves to
every replica: `meles server --operator-status` asks all of them and shows
the leader's answer on the Cluster page. The status lives in memory
(queue, running scans, the last 20 finished scans, totals since the start,
held pods) and starts empty after a restart; the reports keep the results.
`/status` names images, namespaces and pods, so the chart's NetworkPolicy
lets only the server (and `networkPolicy.operatorMetricsFrom`) reach port
8080.

`meles_operator_reports{namespace,status}` is a collector that counts the
MalwareReports in the informer cache at each scrape, on the leader only
(every replica caches them; one set of series avoids double counts in
`sum`). It shows the state of the cluster, while the other metrics only
count since the start. Its `namespace` label is the report's, as in
kube-state-metrics, hence `honorLabels` in the ServiceMonitor. The chart's
Grafana dashboard (`charts/meles/dashboards/`) and its alerts
(`operator.prometheusRule`, tested with promtool in `hack/rules/`) build on
these metrics. The alerts select by `job`, the metrics service's name,
because `namespace` is the report's. `meles_operator_infected` has one
series per Infected report, labelled with workload, container and image,
so that `MelesInfectedWorkload` names them; Clean reports get no such
series, which keeps the number of series small. Error and Incomplete alert only after
`errorFor` (6h): the operator retries failed scans meanwhile, and a pull
that fails once is no news. `MelesOperatorDown` is critical with the scan
gate, since new pods in gated namespaces are then admitted ungated or held.

### Ignore rules

`MalwareIgnore` (namespaced, for teams) and `ClusterMalwareIgnore` (for
administrators); RBAC decides who may write them. Rules apply when reports
are written, without a rescan: the report keeps the raw result, so a changed
rule only re-evaluates it. Ignored entries stay visible, marked with the
rule. Every rule needs a reason and an expiry date at most a year ahead. A
scan error can never be ignored. The status of the rule objects lists
invalid and expired rules (also those without `sha256` and without
evidence), and as warnings those that have matched nothing for a while.

Evidence (`evidence`, one checkable fact per line) is kept in the rule, not
copied into the reports: a report holds up to 200 ignored entries and an
object in etcd at most about 1.5 MB, so a match carries only the rule's name
and object (`source`), and the UI looks the evidence up. meles cannot verify
evidence itself, apart from `sha256`: the package database in an image
(apk, dpkg) is written by the image's author and proves nothing about a
malicious image. A rule without `sha256` ignores any content that matches
it, so it must say why that is safe: since v0.6.0 such a rule without
evidence is invalid (v0.5.0 warned). The CRD does not enforce it with a
validation rule, so that an existing object keeps working on the API server
and its status says what is missing. The mechanism follows how vulnerability teams keep VEX
statements in Git (a decision with evidence and a hard expiry), not the VEX
format: that is tied to CVE ids and package URLs, which malware findings
do not have.

The operator also writes what each rule ignores to the status of its object
(`status.usage`). It counts the matches the current reports carry (by
`source`), so there is no counter of its own that a restart could lose or
that parallel scans would write at once; a changed report re-evaluates the
ignore objects that can apply to it, and every object is evaluated at least
hourly. A rule that has matched nothing for seven days gets a warning. For
a rule without `sha256` the status keeps the contents (sha256) it has
ignored, at most 20, oldest dropped first; a content that is not listed
yet, once the rule had others and its first hour has passed, gives the
event `IgnoredNewContent` and the metric. It only warns: holding such pods
in the scan gate would stop every update of an image whose reviewed file
changes (the PHP sources in every `php` release), and people switch off a
gate that does that. The first hour is a learning period, as a changed
rule re-evaluates reports one after the other with low priority. Events go
out only after the status update succeeded, so a failed update neither
loses nor repeats one.

The server can create rules from its UI (`--cluster-ignore`, chart
`server.clusterReports.ignore`, off by default). Each rule becomes its own
object, not an entry in SQLite, so that the CRDs stay the only source and
`kubectl get malwareignores` shows everything. The objects carry the label
`app.kubernetes.io/managed-by: meles-server` and the creator from
oauth2-proxy's `X-Forwarded-Email` in `meles.io/created-by`. The UI deletes
only objects with that label: RBAC cannot restrict `delete` by label, so the
server checks it, and an object applied from Git would be applied again
anyway. The origin of the others is read from their metadata (Argo CD's
tracking annotation, Flux's labels, Helm's `managed-by`); kubectl leaves no
mark.

The server's own runs apply the `ClusterMalwareIgnore`s (they belong to no
namespace) and `--ignorefile`. Unlike reports, a run keeps the verdict of
its time; a new rule applies from the next run. Runs count only what is not
ignored, the stored report keeps the ignored entries marked. If the rules
cannot be read, the run applies none of them: more counts, never less.

### Private registries

The operator uses the `imagePullSecrets` of the pod and of its service
account, like the kubelet (go-containerregistry `pkg/authn/kubernetes`, not
`k8schain` with its cloud helpers). Reading secrets cluster-wide is a lot of
power, so it is **opt-in per namespace**: the chart creates the ClusterRole
`<release>-pull-secret-reader` (only `get` on `secrets` and
`serviceaccounts`, no `list` or `watch`, never cached), and a team binds it
with a RoleBinding. `operator.pullSecrets.clusterWide` binds it everywhere.
Without the permission the operator scans anyway and reports `Error` only
when the registry refuses, with the `kubectl create rolebinding` command in
the message. `operator.registryAuthSecret` adds one fixed Docker config.
Credentials that only the nodes have (kubelet credential providers for
ECR, Artifact Registry or ACR, containerd's or k3s' registry configuration)
stay out of reach on purpose: the operator does not use `k8schain` and its
cloud helpers. When a registry refuses an image without pull secrets, the
message names this case and `operator.registryAuthSecret`.

Registry mirrors (`--registry-mirror`, `scan.registryMirrors`) are meles'
own, in the shape of containerd's: the node configuration is out of reach
(no kubelet, no CRI). `internal/source` asks each mirror of the image's
registry in order and the registry itself last; layers then come from
whoever served the manifest. A mirror may answer a tag with what it has
cached (Harbor's proxy cache does when the upstream is unreachable), which
is the image the nodes would pull through the same mirror; for a digest
meles checks the served digest, so a mirror cannot swap the content of a
pinned image. The operator scans by digest, and the scan gate pins
released pods to the digest it resolved, through the mirror as well.
Reason: Docker Hub's limit for anonymous pulls is per IP and shared with
the kubelet; rescans through a proxy cache do not use it.

The server and the operator pull images that others name: anyone who may
create a pod, or start a run in the UI. Unchecked, such a reference makes
meles send requests to services inside the cluster or to the cloud metadata
endpoint, and the answer would end up in a report or an event (SSRF). So
`internal/source` checks the address of every connection after the DNS
lookup, which covers redirects and token realms, too: loopback, link-local
(`169.254.0.0/16`, `fe80::/10`), unspecified and multicast addresses are
never used; private addresses (`10/8`, `172.16/12`, `192.168/16`,
`100.64/10`, `fc00::/7`) only for mirror hosts, the registry of the Harbor
that asked the adapter, and entries of `--allow-private-registry`
(`scan.allowPrivateRegistries`). Plain HTTP needs `--insecure-registry`
(go-containerregistry would otherwise fall back to HTTP for private
addresses on its own), and of the body of an error response only a
registry's JSON error or 200 printable characters are kept. Through an
HTTP(S) proxy meles only reaches the proxy, which has to apply its own
rules. The CLI is not restricted: whoever runs it chooses the reference.

Rejected alternatives: reading images from the nodes (needs root on every
node) and scanning the running container filesystem (runtime detection, a
non-goal). meles does not talk to the kubelet or the CRI; the price is a
second pull from the registry (rate limits). A registry mirror or Harbor
with the adapter avoids it.

The operator pulls every image itself: manifest and layers for each scan,
and again for each rescan (at most every `--rescan-interval`, and only after
a signature update) and each retry. It has no pull budget per registry and
does not read headers such as Docker Hub's `ratelimit-remaining`, on
purpose: throttling would only delay scans (and hold gated pods longer)
while the kubelet still runs into the same limit. A pull-through cache
helps both, credentials in `operator.registryAuthSecret` raise meles' own
limit; without either, the admin accepts the second pull.

### Scan gate

Off by default: meles only reports, and the operator has no permission to
change pods. Turned on by the administrator (`operator.gate.enabled`,
`--gate`):

- A mutating webhook in the operator (`/gate/enforce`, `/gate/audit`, one
  webhook per mode with its own `namespaceSelector`) adds the scheduling
  gate `meles.io/scan` to new pods in namespaces labelled
  `meles.io/gate: enforce` or `audit` and records the mode in the
  annotation `meles.io/gate-mode`, so the operator needs no access to
  namespaces. Never in `kube-system` or the namespace of meles (clamd would
  wait for its own scan). Pods with the annotation `meles.io/gate: skip`
  and pods bound to a node already (static pods) pass unchanged. The mode
  is set also on a pod created with the gate already: it comes from the
  namespace, never from the creator of the pod.
- The operator resolves the tags itself (a gated pod has no `imageID` yet,
  `source.Resolve`, with the pod's pull secrets), requests the scans with
  the highest priority and writes the reports as usual. In one patch with
  an optimistic lock it pins the pod's images to the scanned digests
  (`image` is one of the few mutable fields of a pod) and removes the gate.
  So exactly what was scanned runs, even if the tag moved meanwhile; the
  kubelet later reports the same digest, and the report stays as it is.
- `Clean` releases (ignored findings do not count). `Infected` holds, with
  an event on the pod (`ScanGateHeld`); a rollout of an infected version
  leaves the old pods running. `Incomplete` and image or registry errors
  hold in `enforce`; `audit` holds only `Infected`. There is no maximum
  wait: a held pod is visible. Known digests are released at once; rescans
  never gate. Changed ignore rules and the rescan annotation re-evaluate
  held pods like any other.
- Reports record where an `Error` came from (`errorSource`): `Engine`
  (clamd unreachable, timeout, protocol; `scan.EngineError`) or `Image`.
  Engine errors release with `--gate-fail-open` (event
  `ScanGateReleasedUnscanned`) and are retried after at most 5 minutes; an
  image that cannot be resolved is tried again after 5 minutes as well.
- Queue order: gated pods first, then new images, then rescans; a queued
  scan moves up when a gated pod needs it.
- The webhook runs in every operator replica, scanning only on the leader;
  the chart runs two replicas while the gate is on.

Protection (`operator.gate.protect`, on with the gate): a
`ValidatingAdmissionPolicy`, bound to the same namespaces as the webhook,
closes the ways a namespace member could let an image run unscanned:

| Bypass | Refused |
|---|---|
| `meles.io/gate: skip` | unless the namespace has `meles.io/gate-skip=allowed` (members cannot label namespaces) |
| `spec.nodeName` on a new pod (gates are refused on bound pods) | unless the kubelet creates it (`system:nodes`, mirror pods) |
| removing the scheduling gate | unless the operator does it |
| `meles.io/gate-mode: audit` (releases `Incomplete`) | outside `audit` namespaces, unless the operator does it; also covers pods created with the gate while the webhook was down |
| changing the image of a pod after its release | unless the operator does it (pinning at release) |

Ephemeral containers (`kubectl debug`) stay possible: they are a
subresource that needs `pods/ephemeralcontainers`, which `edit` does not
have. The policy runs in the API server: it only checks requests, so an
outage of meles blocks nothing more. `validationActions` `[Warn]` or
`[Audit]` show what it would refuse before it does.

Why gate instead of reject: a webhook may take at most 30 seconds, a scan
takes minutes, and rejected pods cause retry loops in the ReplicaSet
controller.

**Webhook, not `MutatingAdmissionPolicy`.** Since Kubernetes 1.36 the gate
can be added without a webhook, by a `MutatingAdmissionPolicy` evaluated in
the API server. It needs no webhook certificate, but it always applies: if
meles is down, nobody removes the gate, and every new pod in a gated
namespace waits (updates, scale-ups, CronJobs, replacements after a node
failure; a rolling update with `maxUnavailable` still stops some old pods).
That is fail-closed only. The webhook runs inside the operator: if the
operator is down, so is the webhook, and with `failurePolicy: Ignore` (the
default) pods start unscanned; `Fail` is available for fail-closed. Failures
of meles' own infrastructure (clamd unreachable, timeouts) follow the same
setting (`operator.gate.failOpen`); image and registry errors hold the pod. The policy may come later as an option for
administrators who want fail-closed and no webhook certificate.

## Server and cluster reports

The page **Cluster** reads the operator's `MalwareReport`s through an
informer from the Kubernetes API. There is no copy in SQLite: the CRDs stay
the only source, and `kubectl`, policies and kube-state-metrics read the
same data. The server only records each change of a report (new result,
deletion) in SQLite as history, without duplicates after restarts; deletions
missed while it was down are added after the start. `--history-days` (365)
prunes it, keeping the last entry of each report.

Several clusters will be a layer of their own later (a central server
collecting from the servers per cluster); the operator stays cluster-local.
The `cluster` column (`--cluster-name`) prepares that.

The server also runs the selftest (`--selftest-interval`, 6 hours), because
the state of clamd in the top bar only says that clamd answers, not that it
still finds anything. It uses the scanner of the server's runs, without the
layer cache (a cached layer would pass without asking clamd) and without the
address restrictions for registries (the test images are on loopback, no
user input reaches this path). While it fails it is repeated every 30 seconds.
The result stays in memory, as the server runs it again at start, and it does
not affect `/readyz`: an unready server would hide the warning.

## Harbor adapter

`meles harbor-adapter` implements Harbor's
[pluggable scanner API](https://github.com/goharbor/pluggable-scanner-spec)
v1.2. Harbor knows vulnerability and SBOM reports only, so a finding becomes
a vulnerability of severity `Critical` (signature as ID, path as package;
layer, status and sha256 under `vendor_attributes`) and a skipped file one of
`--skipped-severity` (`Critical`). The report itself names the engine and
signature version under `vendor_attributes.meles.engine` (`engine`,
`signatures`, `raw`), also when it is clean. Harbor stores only the entries
and drops this field; it is for clients that read the adapter's reports
directly. Harbor's *Prevent vulnerable images from running* then refuses
infected images at the registry. Harbor passes registry credentials with
every request; Harbor's internal registry address (`harbor-core:80`) is
completed with `--harbor-namespace`.

A Harbor project uses one scanner, so the adapter can chain another adapter
(`--upstream-url`, e.g. Trivy): every scan goes to both, the reports are
merged, SBOM requests are passed through, and a failing upstream fails the
scan.

## Security model

| Component | Kubernetes permissions | Exposed |
|---|---|---|
| clamd + proxy | none | TLS port 3310 with token; NetworkPolicy: only pods of the release (plus `networkPolicy.clamdExtraFrom`) |
| Mirror | none | HTTP, only for clamd (NetworkPolicy) |
| Server | read `malwarereports` cluster-wide, `patch` for the rescan button (optional; cannot change the result in the status); with UI ignore rules (off by default) `create`/`delete` on `malwareignores` and `clustermalwareignores` | UI and API without login of its own: oauth2-proxy sidecar or keep internal |
| Operator | read `pods`, `nodes`, `jobs`; write `malwarereports` and, as the only component, `malwarereports/status` (the result); read ignore rules, write their status; leases and events in its namespace; `get` on `secrets`/`serviceaccounts` only where a namespace grants it; with the scan gate `patch` on `pods` and `create` on events in all namespaces | health port; `/metrics` and `/status` on 8080 (NetworkPolicy: server and `operatorMetricsFrom` only); with the scan gate the webhook (HTTPS, port 9443) |
| Harbor adapter | none | HTTP API with bearer token |

- No component needs to run as root; the meles image is non-root on
  `cgr.dev/chainguard/static`. Every pod of the chart, clamd included,
  runs as non-root and meets the `restricted` Pod Security level.
- clamd parses untrusted files from every image; that is its job, and the
  reason it runs in its own pod without permissions and behind the proxy.
- Everyone who can open the UI sees the reports of all namespaces, and with
  UI ignore rules can take findings out of the verdict in any namespace.
  The creator is recorded from oauth2-proxy's headers, which are only
  trustworthy because the server then listens on 127.0.0.1 behind it.
- Image references from pods and UI runs are untrusted: the server and the
  operator refuse registries on loopback, link-local and, unless allowed,
  private addresses (see [Private registries](#private-registries)).
- The scan gate holds also against members of a gated namespace who may
  create and update pods there (`edit`), with `operator.gate.protect` (on
  by default with the gate; see [Scan gate](#scan-gate)). It does not hold
  against someone who may change the namespace's labels, the webhook or
  the policy, or create ephemeral containers: cluster administrators.
- A full review (permissions, pull secrets, clamd's attack surface, network
  paths, tokens, supply chain of the images) is planned before the release.

## Decisions

| Topic | Decision | Reason |
|---|---|---|
| Language | Go | go-containerregistry, controller-runtime, one binary |
| CLI | cobra; every flag also as `MELES_<FLAG>` | a common convention for CI tools: change the default per CI environment |
| ClamAV | clamd over INSTREAM, no `clamscan` fallback, no libclamav | license, database in memory once |
| YARA | ClamAV's YARA support; rules in the common subset of ClamAV and YARA-X; curated, licensed set distributed through the mirror | no CGO, engine switch possible later, one distribution path |
| YARA rules version | hash of the loaded rules in the clamd-proxy's `VERSION` reply | rescans and caches follow without a new mechanism |
| PUA signatures | off by default | false positives on Alpine packages and minified JavaScript |
| Scan unit | layer, not the final filesystem | whiteout findings, cache per digest |
| Layer cache | server, operator and Harbor adapter only, not the CLI | the key includes the signature version, which changes several times a day: a CLI cache would rarely hit between CI runs and needs a kept cache directory |
| Multi-arch | all platforms by default | an amd64 runner must not call an infected arm64 variant clean |
| Exit codes | `1` on findings and skipped files, `2` fixed for errors | a security gate: a finding fails the pipeline without extra flags, and errors are distinguishable |
| SARIF | one run for all images; skipped files as warnings, ignored entries as suppressions, failed scans as an unsuccessful invocation; fingerprint without the digest | an incomplete or failed scan must not look clean; alerts survive a new image version |
| Web UI | server-rendered, embedded, no CDN | one binary, offline, strict CSP |
| Database | SQLite (`modernc.org/sqlite`, pure Go) on a PVC, one replica | no CGO, no database service |
| Schedules | cron (`robfig/cron`); a run is skipped while the previous one is active | familiar syntax |
| Login | none in the server | authentication belongs in the infrastructure |
| Cluster reports | read from the CRDs, history only in SQLite | one source of truth |
| Ignore rules from the UI | off by default; one CRD object per rule, labelled as the server's; the UI deletes only those; server runs apply `ClusterMalwareIgnore`s | an ignore rule can let an image pass the scan gate; the CRDs stay the one source; Git-managed rules are changed in Git |
| Operator reports | one per workload and container, owned by the workload | teams see their own, cleanup by garbage collection |
| Pull secrets | opt-in per namespace | cluster-wide secret access is a lot of power |
| Registry rate limits | the operator pulls every image itself, no throttling of its own; pull-through cache or credentials recommended | a cache helps the kubelet too, throttling only delays scans |
| Scan gate | off by default; webhook with scheduling gates, digest pinning, mode per namespace label | admin decides; scans take minutes; exactly the scanned image runs; fail-open possible |

## Planned improvements

Not built yet, but intended, in no fixed order.

- **clamd from outside the cluster.** A `TLSRoute` (Gateway API, TLS
  passthrough, experimental channel) in the chart, so that CI jobs without
  cluster access can use the clamd workers. Passthrough, because TLS and the
  token check live in the clamd-proxy; optionally mTLS in the proxy.
- **Signature databases outside your own cluster.** Today every cluster
  runs its own mirror that downloads from Cisco Talos. A way to distribute
  the database to clusters and CI runners without each of them talking to
  Talos (an OCI artifact or a private mirror), within the terms of Cisco
  Talos for redistribution.

## Non-goals

- No replacement for supply-chain protection (signatures, SBOMs) or runtime
  detection.
- No antivirus engine of its own.
- **No scanning of node filesystems.** To read a node's filesystem, a
  scanner has to run as a privileged pod on every node with the host's root
  mounted. From there it can read every pod's secrets, the kubelet's
  credentials and, on control-plane nodes, the etcd data, and it would parse
  untrusted files with all of these rights. meles does the opposite: the
  parser (clamd) runs in a pod without any permissions.

  Many clusters have little use for such a scan anyway. Node operating
  systems such as Talos Linux, Flatcar Container Linux or Bottlerocket boot
  from an immutable, read-only image, and their workloads come from
  container images, which is what meles checks. Where a policy still asks
  for antivirus on the hosts themselves, that belongs to the infrastructure
  that builds and manages the nodes, for example a node image or a
  Terraform or Ansible setup that installs and runs a scanner on the host.
  A cluster workload is the wrong place for it. Malware that arrives in a
  running container is the job of runtime detection.

  meles checks what is meant to run before it starts, and with the scan
  gate exactly that digest runs.
- meles never deletes or changes files or image contents. By default it only
  reports; with the scan gate on, it holds new pods until their image is
  scanned.
