# Changelog

Released versions of unified-vps-panel, newest first. The machine-readable
list the update check uses is [versions.json](versions.json); how a version
gets there is in [RELEASING.md](RELEASING.md).

## 1.0.0

First versioned release. The stack is the one already live-tested before
versioning — Xray, SSH, Hysteria2, DNSTT, OpenVPN, the terminal menu, the
Telegram panel and the HTTPS web panel on Ubuntu 22.04/24.04/26.04 — plus:

- The installer records its edition, version, its own SHA-256 and the time,
  only after verification passes. `menu version` shows it; so do the
  terminal, Telegram and web headers and System information.
- System & Tools → **Update script** now checks released versions, updates
  or repairs to an exact released installer, and offers previous versions
  to roll back to — in the terminal, Telegram and the web panel alike.
  Installers are downloaded at the release's exact commit and verified by
  edition, version and SHA-256, an automatic backup is taken first, and
  nothing runs without a typed `RUN` (or `ROLLBACK`).
- `menu update [--yes] [--repair]` and `menu rollback [version] [--yes]`.
