# meles-clamd

The image for the clamd workers of the meles Helm chart:
`ghcr.io/movray/meles-clamd`, for linux/amd64 and linux/arm64. It holds
ClamAV (clamd, freshclam, clamdscan) from the Alpine Linux packages on a
minimal Alpine root file system, see the [Dockerfile](Dockerfile), and runs
as user 65532. It contains no ClamAV signature database: freshclam loads it
from the meles mirror at runtime.

meles itself does not run in this image and does not link against
libclamav; it talks to clamd over its network protocol.

On its own, the image starts clamd with [clamd.conf](clamd.conf) (TCP port
3310, database in `/var/lib/clamav`); [freshclam.conf](freshclam.conf)
fetches the database from Cisco Talos:

```bash
docker volume create clamav-db
docker run --rm -v clamav-db:/var/lib/clamav --entrypoint freshclam ghcr.io/movray/meles-clamd:<version>
docker run -d -p 127.0.0.1:3310:3310 -v clamav-db:/var/lib/clamav ghcr.io/movray/meles-clamd:<version>
```

## Licenses and source code

The image contains third-party software under its own licenses, among
others under the GNU General Public License version 2:

| Software | License | Source |
|---|---|---|
| ClamAV (clamd, freshclam) | GPL-2.0, parts under other licenses (see `COPYING*` in the source) | [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav), tag `clamav-<version>` |
| UnRAR library (package `clamav-libunrar`) | UnRAR license (freeware, not GPL; see `libclamunrar/license.txt` in the ClamAV source) | as ClamAV |
| Alpine Linux packages (busybox, musl, OpenSSL, ...) | per package, e.g. GPL-2.0 for busybox | [alpine/aports](https://gitlab.alpinelinux.org/alpine/aports), branch of the Alpine release, file `<repo>/<package>/APKBUILD` |

The exact versions are in the image itself:

```bash
docker run --rm --entrypoint clamd ghcr.io/movray/meles-clamd:<version> --version
docker run --rm --entrypoint cat ghcr.io/movray/meles-clamd:<version> /etc/alpine-release
# every Alpine package with version and license (the image has no apk)
docker run --rm --entrypoint awk ghcr.io/movray/meles-clamd:<version> -F: \
  '/^P:/ {p = $2} /^V:/ {v = $2} /^L:/ {print p "-" v ": " $2}' /lib/apk/db/installed
```

The license of each Alpine package is also in the package's `APKBUILD`;
Alpine keeps the source tarballs of the packages it builds under
`https://distfiles.alpinelinux.org/distfiles/v<major.minor>/`.

**Written offer:** for at least three years after we last publish a given
version of `meles-clamd`, we provide the complete corresponding source code
of the GPL-licensed software in that version on request, for no more than
the cost of physically performing the distribution. Open an issue in
[movray/meles](https://github.com/movray/meles/issues) and name the image
version or digest.

meles itself is licensed under Apache-2.0, see [LICENSE](../../LICENSE).
