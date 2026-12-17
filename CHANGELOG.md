# Changelog

© TECHCLIN · UNIFIED VPS — [vps-autoscript](https://github.com/techclin/vps-autoscript)
with a web panel. Newest first.

Every change in VPS-AUTOSCRIPT is included here. For the full list,
see the [main changelog](https://github.com/techclin/vps-autoscript/blob/main/CHANGELOG.md).

## 1.0.5

*2026-12-17 — Hysteria2 updated, more systems supported*

- **Hysteria2 v2.14.1.** Fixes leaks after failed logins and when
  port-hopping connections close.
- **Ubuntu 20.04 and Debian 10, 11, 12 and 13 now work too**
  (Ubuntu 22.04, 24.04 and 26.04 as before). Old systems like
  Ubuntu 20.04 and Debian 10/11 no longer get security updates,
  so a newer system is safer where you can choose.
- **New liquid-glass web panel.** Clear glass sidebar and cards,
  slide-in menu and bottom tab bar on phones. Same pages and options.
- **SSH payload, both ways.** Any payload works whether your app
  waits for the 101 response or starts SSH straight away with no
  response.
- **Dropbear version menu** (SSH menu): 2019.78 default (more stable in our tests), short menu with Older versions and Newer versions submenus, Latest (system) selectable. 2019.78 is old, has no ed25519 host key and misses later security fixes, with a warning.
- **Step-by-step installer screens** on a terminal; full log still saved.
- **Panel colours toned down** (darker navy, less pink); plain http panel address redirects to https.
- **Web panel loads reliably** even when a phone browser or VPN connection stalls: one slow panel connection no longer blocks the others.
- **OpenVPN payload works too.** The same any-payload on 443/80 now routes OpenVPN apps to OpenVPN and SSH apps to SSH automatically; /ovpn-ws stays real WebSocket.
- **Web panel much darker** (near-black navy glass).
- **Web panel loads on OpenVPN.** The panel sits on the server's own public IP, which OpenVPN clients silently dropped, and some apps/browsers bypass tunnel DNS. Now traffic to the server IP goes direct while everything else stays in the VPN, so the panel loads while connected. Just disconnect and reconnect OpenVPN; downloading the fresh profile also works.
- **Server access while on OpenVPN.** Some apps block the server domain/IP while connected, so the panel and SSH cannot reach it. The account card now shows the tunnel gateway (TCP profile 10.8.0.1, UDP profile 10.9.0.1): panel https://10.8.0.1:2083 or https://10.9.0.1:2083 (certificate warning is expected, tap Advanced then Proceed), SSH on the same gateway ports 22/109/143.
- Same ports, links, menus and accounts.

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
