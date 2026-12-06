# The clamd workers of the meles chart: the official ClamAV image by Cisco
# Talos, unchanged, with the Alpine packages upgraded, so that a fix in
# busybox or OpenSSL does not wait for the next build of the official image.
# The "_base" variant contains no signature database: clamd gets it from the
# meles mirror, and meles never redistributes it. Built, scanned and signed
# by the release workflow as ghcr.io/movray/meles-clamd.
#
# ClamAV is licensed under GPLv2; its source is at
# https://github.com/Cisco-Talos/clamav (tag clamav-<version>, see
# "clamd --version"), the Alpine packages' sources at
# https://gitlab.alpinelinux.org/alpine/aports.
#
# The official image is built for linux/amd64 only.
FROM docker.io/clamav/clamav:1.4_base@sha256:5293d181ec64eb47dc85f5692294a84aaa7fae22dd28a627edff38d8c4a59e1f
RUN apk upgrade --no-cache
LABEL org.opencontainers.image.source="https://github.com/movray/meles" \
      org.opencontainers.image.description="ClamAV (by Cisco Talos) with upgraded Alpine packages, for the meles clamd workers; no signature database"
