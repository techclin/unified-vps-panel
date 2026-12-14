# Changelog

© TECHCLIN · UNIFIED VPS — [vps-autoscript](https://github.com/techclin/vps-autoscript)
with a web panel. Newest first.

Every change in VPS-AUTOSCRIPT is included here. For the full list,
see the [main changelog](https://github.com/techclin/vps-autoscript/blob/main/CHANGELOG.md).

## 1.0.2

*2026-12-14 — faster connections*

- **gRPC now works on 443 and 80**, as well as 2053, and gRPC upload
  is faster. Port 80 has no TLS, and some new apps refuse plain
  VLESS/Trojan there — use 443 or VMess.
- **SSH payload and SSH-WS connect faster**, with less freeze during
  heavy use. Your speed still depends on your network provider.
- **DNSTT is faster**, now lands on OpenSSH, and has an MTU choice:
  1231 (default), 1232, 1024 or 512.
- The new gRPC links and DNSTT MTU option are on the terminal,
  Telegram and web panel, in the same order.
- Fixes: UDP gateway leak, gRPC IP limits, Xray DNS security, the
  coloured OpenSSH tunnel banner, and old Telegram menus after an
  update.
- Nothing was removed. All old ports, paths and links still work.

## 1.0.1

*2026-12-13 — new headers*

- **© TECHCLIN · UNIFIED VPS headers**, with the script version shown
  clearly on the terminal, Telegram, web panel and installer.
- The default SSH banner now says © TECHCLIN. A banner you edited
  yourself is kept.

## 1.0.0

*2026-12-13 — first versioned release*

- The full VPS-AUTOSCRIPT server: Xray, SSH, Hysteria2, DNSTT and
  OpenVPN on Ubuntu 22.04, 24.04 and 26.04.
- **HTTPS web panel** with accounts, settings, speedtest and all 19
  System & Tools options, same as the terminal and Telegram.
- **Update, repair and rollback** on every panel, with a backup taken
  first. Rollback keeps accounts, settings and certificates, but it
  is not a full snapshot.
