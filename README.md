# © TECHCLIN · UNIFIED VPS

**[vps-autoscript](https://github.com/techclin/vps-autoscript) with a web panel**
(repo/edition `unified-vps-panel`).

Same tunnel server — Xray (gRPC on 443, 80 and 2053), SSH, Hysteria2,
DNSTT and OpenVPN — same terminal
menu, same Telegram panel, same accounts. This edition adds one thing: you
can also manage it all from a browser.

For features, ports, DNSTT setup and notes, see the
[main repo](https://github.com/techclin/vps-autoscript). This page only
covers the web panel.

**Install only one edition per VPS** — they use the same ports and files on
purpose. Want this in 14 languages? See
[unified-vps-panel-multi-language](https://github.com/techclin/unified-vps-panel-multi-language).

**All ports are open by default, TCP and UDP** — another app on a
free port just works. **System & Tools → Ports** (terminal, Telegram
or web) can close everything the script does not use, or open and
close one specific port; outgoing always stays open. An app that
listens publicly is on the internet while its port is open, so give
it a strong password. Internal services stay on loopback.

No script password, no licence check, all the code is in this repo.

## The web panel

- `https://your-domain:2083`, with your server's real Let's Encrypt certificate
- Live dashboard with CPU, RAM and network charts
- Every account, Auto Reboot, settings, the official Ookla Speedtest and
  **all 19 System & Tools options in terminal order** — on the web panel
  and Telegram alike, from service status to change domain, update and
  uninstall (SlowDNS shows its real status and the terminal's refusal
  where UDP 53 belongs to Hysteria2/DNSTT)
- Glass design, no CDN, nothing loaded from anywhere else
- **No default password** — first visit creates your admin account

Same server, same accounts, whichever you open: web, `menu`, or Telegram.

## Screenshots

Web panel login and dashboard, terminal menu, and Telegram panel
(domain and IP blurred):

| Web login | Web dashboard | Terminal menu | Telegram panel |
|---|---|---|---|
| ![Web panel login](docs/images/web-login.svg) | ![Web panel dashboard](docs/images/web-dashboard.svg) | ![Terminal menu](docs/images/terminal-menu.svg) | ![Telegram panel](docs/images/telegram-panel.svg) |

## Install

You need a fresh VPS with **Ubuntu 20.04, 22.04, 24.04 or 26.04, or Debian 10, 11, 12 or 13 (x86_64)**, root
access, and a domain already pointed to the VPS IP (an `A` record).

```bash
apt-get update -y && apt-get install -y wget && wget -O install.sh https://raw.githubusercontent.com/techclin/unified-vps-panel/main/install.sh && chmod +x install.sh && ./install.sh
```

The installer asks for your domain. Rerunning it is safe and keeps your
accounts and settings. When it finishes, type `menu`.

Versions: `menu version` shows what is installed, and **System & Tools →
Update script** (terminal, Telegram or web) checks released versions,
updates, repairs, or rolls back to a previous one — verified, backed up
first, and only when you say so. See [CHANGELOG.md](CHANGELOG.md).

## First visit

Open `https://your-domain:2083` and create your admin account. You need the
random **one-time setup code** printed at the end of the install (or in
`menu` → **14 Web Panel** → Status), so scanners who find the port cannot
claim your panel. Choose your own username and password (10+ characters);
the code stops working once setup succeeds. Terminal alternative:
`menu web-panel setup`.

`menu` → **Web Panel** (or `menu web-panel status|start|stop|restart|clear`)
shows the URL, resets the password, or switches the panel off. Off means
off: a reboot or an update does not bring it back.

The panel can manage every account, so its password matters most — make it
strong, and delete or replace the seeded `admin` Xray accounts.

## Contact and support

- **Questions, test reports and help:** [Telegram group](https://t.me/+KfbiD7eYYME5Y2Y0)

- **Free forever.** If it saved you money, a tip helps keep it maintained:

  - **Binance ID:** `383887370`
  - **Plasma:** `@clin`

- A star ⭐ helps too.

## Licence

Copyright (C) 2026 techclin. GPLv3, see [LICENSE](LICENSE). Upstream tools
keep their own licences (Hysteria2 MIT, DNSTT CC0, Xray and OS packages
their own); the Ookla Speedtest CLI is proprietary and downloaded from Ookla
at install time, never bundled here.

Dropbear version: SSH menu → Dropbear version (or `menu dropbear-version`). 2019.78 is the default (more stable in our tests), then Older versions and Newer versions grouped, with Latest (system) selectable; 2019.78 is old, has no ed25519 host key and misses later security fixes.

Web panel: `https://your-domain:2083` — plain `http://your-domain:2083` redirects there.
