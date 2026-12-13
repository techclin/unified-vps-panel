# Changelog

Released versions of unified-vps-panel, newest first. The machine-readable
list the update check uses is [versions.json](versions.json); how a version
gets there is in [RELEASING.md](RELEASING.md).

## 1.0.1

- One display identity everywhere: **© TECHCLIN · UNIFIED VPS**, with a
  prominent `[ vX.Y.Z ]` version badge read from the install marker
  (`[ version unknown ]` when there is no usable marker). The terminal
  header shows the VPS and TECHCLIN block art side by side when it fits
  and steps down cleanly on narrow terminals; Telegram, the web panel
  (login, setup and dashboard), the installer, System information and
  the default SSH banner use the same name. Display only — repo and
  edition IDs, state, services, files, units, environment names and
  update/rollback logic are unchanged, a custom SSH banner is kept, and
  only the exact previous default banner migrates.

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
