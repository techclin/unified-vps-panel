# Changelog

© TECHCLIN · UNIFIED VPS — [vps-autoscript](https://github.com/techclin/vps-autoscript)
with a web panel. Newest first.

Every change in VPS-AUTOSCRIPT is included here. For the full list,
see the [main changelog](https://github.com/techclin/vps-autoscript/blob/main/CHANGELOG.md).

## 1.0.10

*2026-12-25*

- **HTTP proxy added** on port 3128, for APN/browser use.
  Same username and password.
- **SOCKS4 added** on port 1081. Userid is `username:password`.
- HTTP proxy and SOCKS4 are TCP only.
- **One account for everything:** SSH, DNSTT, OpenVPN, SOCKS5,
  SOCKS4 and HTTP proxy share one quota and one session limit.
- **SOCKS5 UDP improved,** and quota counts live while connected.
- **Cleaner account cards.** Payloads and OpenVPN files are behind
  buttons; requested items delete themselves after 2 minutes.
- **Online refreshes every 5 seconds** in Telegram, so stale
  sessions disappear.

## 1.0.9

*2026-12-23*

- **Renewing an expired or quota-used-up account works again.**
  Renewing now resets usage and re-enables the account, so the same
  username and password log in again. No need to delete and recreate.
- **Xray pinned to v26.12.22** (hash-verified download), so a future
  Xray release cannot break fresh installs or updates overnight.
- **OpenVPN profiles for port 443 and 80** are now downloadable, with
  the payload to paste in your injector app shown on the account card.
- **SSH WebSocket payloads shown** on the SSH account card, for
  port 443 and 80.
- Removed the confusing tunnel-gateway explanation from account cards.
- Unsupported systems (for example 32-bit) are now refused before
  anything is changed.

## 1.0.8

*2026-12-18*

- **Updating from old versions fixed.** The Dropbear service handover
  no longer gets blocked by a leftover old Dropbear process, so
  updates complete and the version marker moves.
- **Dropbear build dependencies checked properly** (including zlib),
  and after a fallback the default 2019.78 is retried on the next
  install instead of being permanently demoted.

## 1.0.7

*2026-12-18*

- **Dropbear SSH sessions now show in Online.** Before, only OpenSSH
  sessions were listed.
- **SSH quota, session/IP limits and autokill now count Dropbear
  users correctly.** Xray and Hysteria were not affected.

## 1.0.6

*2026-12-18*

- **Debian 10/11 fix:** Dropbear 2019.78 now installs properly on
  providers whose mirror is missing the archived Debian security
  packages. Before, it could fall back to the system version.

## 1.0.5

*2026-12-17*

- **Hysteria2 updated to v2.14.1.**
- **More systems supported:** Ubuntu 20.04, 22.04, 24.04 and 26.04,
  and Debian 10, 11, 12 and 13. Ubuntu 20.04 and Debian 10/11 are
  old and no longer get security updates, so use a newer system
  where you can.
- **SSH and OpenVPN any-payload** now work on ports 443 and 80,
  whether your app waits for the 101 response or connects straight
  away.
- **Dropbear 2019.78 is now the default** for stability. SSH menu
  → Dropbear version lets you switch to older, newer or Latest
  (system). Older versions are less secure, and the menu warns
  you first.
- **Step-by-step installer screens** instead of one long scroll.
  The full log is still saved on the server.
- **New dark liquid-glass web panel.** Same pages and options.
  A panel address typed without https now redirects to https.
- Accounts, ports, links and menus stay the same.

## 1.0.4

*2026-12-16 — safer downloads*

- If a download is cut halfway during an install or update, your
  working files stay as they were. Each new file is checked in full
  before it replaces the old one, so a bad network cannot break the
  menu. Just rerun the same command.
- Nothing else changed: same ports, links, menus and accounts.

## 1.0.3

*2026-12-16 — Ports menu, all open by default*

- **All ports are open by default, TCP and UDP.** Another app on any
  free port is reachable from outside, with no firewall change.
  Updating an older install opens it too.
- **New Ports menu** in System & Tools, same on the terminal,
  Telegram and web panel: view current ports, open all ports not
  used by the script, close them all, or open and close one specific
  port. Your choice survives updates. Script ports always stay open,
  and outgoing always stays open, or tunnels and updates would break.
- An app that listens on a public address is reachable from the
  internet while its port is open, so give it a strong password.
  fail2ban stays on, and internal services stay private on loopback.
  Ports this script uses still conflict, and incoming UDP
  20000–30000 still goes to Hysteria2.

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
