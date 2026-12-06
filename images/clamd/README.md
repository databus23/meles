# meles-clamd

The image for the clamd workers of the meles Helm chart:
`ghcr.io/movray/meles-clamd`. It is the official ClamAV image by Cisco Talos,
`clamav/clamav:1.4_base`, unchanged, with its Alpine packages upgraded
(`apk upgrade`, see the [Dockerfile](Dockerfile)). It contains no ClamAV
signature database: clamd loads it from the meles mirror at runtime.

meles itself does not run in this image and does not link against
libclamav; it talks to clamd over its network protocol.

## Licenses and source code

The image contains third-party software under its own licenses, among
others under the GNU General Public License version 2:

| Software | License | Source |
|---|---|---|
| ClamAV (clamd, freshclam) | GPL-2.0, parts under other licenses (see `COPYING*` in the source) | [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav), tag `clamav-<version>` |
| Alpine Linux packages (busybox, musl, OpenSSL, ...) | per package, e.g. GPL-2.0 for busybox | [alpine/aports](https://gitlab.alpinelinux.org/alpine/aports), branch of the Alpine release, file `<repo>/<package>/APKBUILD` |

The exact versions are in the image itself:

```bash
docker run --rm --entrypoint clamd ghcr.io/movray/meles-clamd:<version> --version
docker run --rm --entrypoint cat ghcr.io/movray/meles-clamd:<version> /etc/alpine-release
docker run --rm --entrypoint apk ghcr.io/movray/meles-clamd:<version> info -v
```

The license of each Alpine package is listed by
`apk info -a <package>` and in the package's `APKBUILD`; Alpine keeps the
source tarballs of the packages it builds under
`https://distfiles.alpinelinux.org/distfiles/v<major.minor>/`.

**Written offer:** for at least three years after we last publish a given
version of `meles-clamd`, we provide the complete corresponding source code
of the GPL-licensed software in that version on request, for no more than
the cost of physically performing the distribution. Open an issue in
[movray/meles](https://github.com/movray/meles/issues) and name the image
version or digest.

meles itself is licensed under Apache-2.0, see [LICENSE](../../LICENSE).
