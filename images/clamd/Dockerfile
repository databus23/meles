# The clamd workers of the meles chart: ClamAV from the Alpine Linux
# packages (clamd, freshclam, clamdscan), on a minimal Alpine root file
# system, for linux/amd64 and linux/arm64. No signature database: clamd gets
# it from the meles mirror, and meles never redistributes it. Built, scanned
# and signed by the release workflow as ghcr.io/movray/meles-clamd.
#
# ClamAV is licensed under GPLv2; its source is at
# https://github.com/Cisco-Talos/clamav (tag clamav-<version>, see
# "clamd --version"), the Alpine packages' sources at
# https://gitlab.alpinelinux.org/alpine/aports (see README.md).
#
# No emulation for other platforms: apk on the build platform installs the
# packages of the target architecture into an empty root, verified with
# Alpine's keys for that architecture (alpine-keys). Package scripts cannot
# run for a foreign architecture and are skipped; the only one needed is
# busybox's, which creates the links to its applets. The packages' own
# scripts would only add the user clamav, which this image does not use: it
# runs as 65532.
FROM --platform=$BUILDPLATFORM docker.io/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS build
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apk add --no-cache alpine-keys; \
    # alpine-release brings /etc/os-release: without it, vulnerability
    # scanners do not recognise the image and report nothing.
    apk add --no-cache --root /rootfs --arch "$arch" --initdb --no-scripts \
      --keys-dir "/usr/share/apk/keys/$arch" --repositories-file /etc/apk/repositories \
      alpine-baselayout alpine-release busybox ca-certificates-bundle \
      clamav-daemon clamav-clamdscan clamav-libunrar freshclam; \
    # What "busybox --install -s" does; the applets are the same on every
    # architecture of the same Alpine release.
    busybox --list-full | while read -r applet; do \
      [ -e "/rootfs/$applet" ] || [ -L "/rootfs/$applet" ] || ln -s /bin/busybox "/rootfs/$applet"; \
    done; \
    # The databases and clamd's socket belong to the user that runs clamd.
    # In the chart they are volumes.
    mkdir -p /rootfs/run/clamav; \
    chown 65532:65532 /rootfs/var/lib/clamav /rootfs/run/clamav; \
    echo 'nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin' >> /rootfs/etc/passwd; \
    echo 'nonroot:x:65532:' >> /rootfs/etc/group; \
    test -x /rootfs/usr/sbin/clamd && test -x /rootfs/usr/bin/freshclam && test -x /rootfs/usr/bin/clamdscan

FROM scratch
COPY --from=build /rootfs/ /
COPY clamd.conf freshclam.conf /etc/clamav/
USER 65532:65532
LABEL org.opencontainers.image.source="https://github.com/movray/meles" \
      org.opencontainers.image.description="ClamAV (by Cisco Talos) from the Alpine Linux packages, for the meles clamd workers; no signature database"
ENTRYPOINT ["/usr/sbin/clamd", "--foreground"]
