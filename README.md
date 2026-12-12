# unified-vps-panel

A full tunnel server for **Ubuntu 22.04, 24.04 or 26.04 (x86_64)** — Xray, SSH, Hysteria2,
DNSTT and OpenVPN, managed from a **web panel**, one simple terminal menu,
or Telegram. Same server, same accounts, whichever you open.

This is the panel edition of
[techclin/vps-autoscript](https://github.com/techclin/vps-autoscript).
**Do not install both on the same VPS** — they use the same ports and
files on purpose. Pick one.

No script password. No licence check. All the code is in this repo, so you
can read it before you run it.

## The menu

Type `menu` after installing. It looks like this (in colour):

```text
╔════════════════════════════════════════════════════════════════════════════╗
║   ██╗   ██╗██████╗ ███████╗                                                ║
║   ██║   ██║██╔══██╗██╔════╝    U N I F I E D  P A N E L                    ║
║   ██║   ██║██████╔╝███████╗    premium tunnel panel                        ║
║   ╚██╗ ██╔╝██╔═══╝ ╚════██║    Xray · SSH · Hysteria2 · DNSTT              ║
║    ╚████╔╝ ██║     ███████║    no script password                          ║
║     ╚═══╝  ╚═╝     ╚══════╝                                                ║
╚════════════════════════════════════════════════════════════════════════════╝
╭─ SERVER ───────────────────────────────────────────────────────────────────╮
│ Domain   vpn.example.com            │ CPU     1 core                       │
│ IPv4     203.0.113.10               │ RAM     ███░░░░░ 344M/957M           │
│ Location Amsterdam, Netherlands     │ Disk    █░░░░░░░ 3.3G/24G            │
│ OS       Ubuntu 22.04 LTS           │ Uptime  12m · load 0.00              │
│ Time     Fri 11 Dec 2026 · 08:30    │ Cert    89 day(s) left               │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ SERVICES ─────────────────────────────────────────────────────────────────╮
│ ● HAProxy         ● nginx           ● Xray            ● SSH                │
│ ● Dropbear        ● WebSocket       ● Payload         ● OpenVPN            │
│ ● UDP gw          ● SSH-SSL         ● SOCKS5          ● Fail2ban           │
│ ● vnStat          ● Hysteria        ● UDP53            ● DNSTT             │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ ACCOUNTS ─────────────────────────────────────────────────────────────────╮
│ SSH 0  VMess 1  VLESS 1  Trojan 1  Shadowsocks 1  Hysteria2 0  Online 0    │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ MAIN MENU ────────────────────────────────────────────────────────────────╮
│  1  SSH  22 · WS · SSL              │  9  All Accounts  online · quota     │
│  2  VMess  WS · gRPC                │ 10  System & Tools  ports · cert     │
│  3  VLESS  WS · gRPC                │ 11  Backup & Restore  rclone         │
│  4  Trojan  WS · gRPC               │ 12  Telegram Bot  panel              │
│  5  Shadowsocks  WS · 8388          │ 13  Banner Message                   │
│  6  Hysteria2  UDP 53/443 · hopping │ 14  Web Panel  HTTPS 2083            │
│  7  DNSTT  DNS tunnel · UDP 53      │ 15  Auto Reboot                      │
│  8  OpenVPN & UDP  1194 · udpgw                                            │
├────────────────────────────────────────────────────────────────────────────┤
│  0  Exit                                                                   │
╰────────────────────────────────────────────────────────────────────────────╯
```

Every protocol has its own submenu: create, trial, renew, delete, check
login, member list, quota and limits, lock, kick, expired accounts.

## Features

- **Xray** — VMess, VLESS, Trojan and Shadowsocks. WebSocket (TLS and
  non-TLS), gRPC, and Shadowsocks direct on 8388.
- **SSH** — OpenSSH, Dropbear, SSH-WebSocket, SSH-SSL, and **any payload**:
  any method, any path, any Host, one request or many pipelined together
  (DarkTunnel, HTTP Injector, HTTP Custom style). One `101`, then SSH.
- **Hysteria2** — UDP 443, UDP 53, and port hopping 20000–30000, all at the
  same time. Any SNI works. Allow Insecure is ON in every link.
- **DNSTT** — real DNS tunnel to SSH, sharing UDP 53 with Hysteria2.
  Needs two DNS records (below).
- **OpenVPN** — TCP and UDP 1194, with `.ovpn` download links.
- **UDP gateway** (udpgw) and **SOCKS5**.
- **Accounts** — you choose the username and password. Quota, IP/device
  limits, expiry, trial accounts, online users. SSH GB quota is real:
  per-session socket traffic, enforced within about a second. Raising a
  maxed account's quota (or renewing an expired one) switches it back
  on by itself; Telegram cards have Refresh, Unlock and Lock.
- **Banner Message** — coloured SSH welcome/rules banner by default,
  HTML so DarkTunnel / HTTP Injector show every rule on its own line
  (plain text for terminal SSH). View, edit, reset, enable or disable
  it in the menu or Telegram.
- **Auto Reboot** — off by default, on the main menu, in
  Telegram and in the web panel: every 6, 12 or 24 hours, or every 30 days, with
  the VPS timezone, the next reboot and a countdown. Counted
  from when you switch it on, then from each boot.
- **Tools** — backup and restore, change domain, fix cert, bandwidth,
  ports, restart, update, uninstall.
- **Speedtest** — the **official Speedtest.net by Ookla** test, in the
  terminal menu, the Telegram panel and the web panel: download,
  upload, ping, jitter, server and the real result URL. Not a fake
  single-stream test. Ookla's CLI is proprietary (downloaded from
  Ookla, not in this repo); running a test accepts Ookla's licence
  and GDPR terms.
- **Web panel** — `https://your-domain:2083`, with your server's real
  Let's Encrypt certificate. Live dashboard (CPU, RAM and network charts),
  every account, and Auto Reboot from any browser or phone — glass design,
  no CDN, nothing loaded from anywhere else. **No default password:** first visit creates your admin account with a one-time setup code.
- **Telegram panel** (optional, admins only) — buttons, not commands:
  dashboard, every protocol, create/trial/renew/delete accounts,
  online users, status and backup from your phone.
- Free Let's Encrypt certificate, renewed automatically. BBR, fail2ban,
  vnStat and a firewall are set up for you.

## What you need

- A fresh VPS with **Ubuntu 22.04, 24.04 or 26.04, x86_64**
- Root access
- A domain already pointed to the VPS IP (an `A` record)

## Install

Copy, paste, done. Nothing to edit — the installer asks for your domain:

```bash
apt-get update -y && apt-get install -y wget && wget -O install.sh https://raw.githubusercontent.com/techclin/unified-vps-panel/main/install.sh && chmod +x install.sh && ./install.sh
```

When it finishes, type:

```bash
menu
```

## Web panel

Open it and create your admin account on first visit:

```text
https://your-domain:2083
```

You need the random **one-time setup code** printed at the end of the
install (or in `menu` → **14 Web Panel** → Status), so scanners who find
the port cannot claim your panel. Choose your own username and password
(10+ characters); the code stops working once setup succeeds. Terminal
alternative: `menu web-panel setup`.

`menu` → **Web Panel** (or `menu web-panel status|start|stop|restart|clear`)
shows the URL, resets the password, or switches the panel off. Off means
off: a reboot or an update does not bring it back.

## Ports

| Service | Ports |
|---|---|
| TLS (Xray WS, SSH payload/WS) | 443, 8443, 2096, 2087 |
| Non-TLS (Xray WS, SSH payload/WS) | 80, 8080, 8880 |
| Xray gRPC | 2053 |
| Shadowsocks direct | 8388 TCP/UDP |
| OpenSSH | 22, 2222, 2223 |
| Dropbear | 109, 143 |
| SSH-SSL | 445, 777 |
| OpenVPN | 1194 TCP/UDP |
| UDP gateway | 7100, 7200, 7300 (in the tunnel) |
| SOCKS5 | 1080 |
| Hysteria2 | UDP 443, UDP 53, UDP 20000–30000 (hopping) |
| DNSTT | UDP 53 (shared with Hysteria2) |
| Web panel | 2083 HTTPS (first-visit setup code) |

Xray paths: `/vmess`, `/vless`, `/trojan`, `/ss`. SSH-WS: `/ssh-ws`.
OpenVPN-WS: `/ovpn-ws`. Any other payload goes to SSH.

## DNSTT setup

DNSTT is off until you add two DNS records. For `vpn.example.com`:

```text
A    tns.vpn.example.com  ->  your VPS IP
NS   t.vpn.example.com    ->  tns.vpn.example.com
```

No AAAA record, and nothing else under `t.vpn.example.com`.
Then open `menu` → **DNSTT** → Setup / reconfigure, or tap
**Setup DNSTT** in the Telegram panel. That menu also
creates DNSTT accounts (ordinary SSH accounts, with a DNSTT card),
shows status and the DNS records, and can restart or disable it.

Hysteria2 on UDP 53 works without these records.

## Good to know

- **Any payload, any SNI.** SSH payloads and Hysteria2 accept any SNI.
- **Allow Insecure is ON** in Hysteria2 links, so the client does not
  check the certificate. That is what makes any SNI work.
- **You choose passwords.** SSH, OpenVPN and Hysteria2 creation asks for
  the username and password. Only trial accounts are automatic.
- **Green dot = working.** The service is running *and* its ports are
  listening. Amber is partly up, red is down.
- **Use strong passwords.** SSH is reachable on 443 and 80, so scanners
  will find it — and the web panel on 2083 can manage every account, so
  its password matters most. Delete or replace the seeded `admin` Xray
  accounts.
- **Many IPs, one phone.** Mobile networks like SMARTY/Three (CGNAT)
  give one phone many IPs and hop pools, and old connections stay open
  a while, so Check login can show several IPs even with an IP limit
  of 1. That does not mean many users: the limit only acts when
  different networks are actively using the account at the same time.
- **QUIC block (optional, off by default).** System & Tools / Telegram
  System / web Settings can block QUIC (UDP 443) inside Xray only,
  forcing YouTube and similar apps to TCP. It can help streaming on
  SMARTY/Three; Hysteria2, DNS, calls and games are not affected.
- **SSH quota scope.** It counts SSH traffic (Dropbear/OpenSSH, including
  payload, WS, SSL and DNSTT). OpenVPN and SOCKS5 are not counted.
- A carrier can still block UDP or check that port 53 is real DNS.
  DNSTT is the route that is actually DNS. It is slow, like all DNS tunnels.

## Contact

Questions, test reports and help: [Telegram group](https://t.me/+KfbiD7eYYME5Y2Y0)

## Support

Free forever. If it saved you money, a tip helps keep it maintained:

- **Binance ID:** `383887370`
- **Plasma:** `@clin`

A star ⭐ and a test report help just as much.

## Licence

Copyright (C) 2026 techclin

GPLv3. See [LICENSE](LICENSE). Use it, change it, share it, but your
version must stay open source under the same licence.

Upstream tools keep their own licences: Hysteria2 is MIT, DNSTT is CC0,
Xray and the Ubuntu packages are under their own licences. The Ookla
Speedtest CLI is proprietary under Ookla's terms, not GPL — it is
downloaded from Ookla at install time (pinned by hash), never bundled
in this repo.

---

`vps autoscript` · `xray` · `vmess` · `vless` · `trojan` · `shadowsocks` ·
`hysteria2` · `dnstt` · `dns tunnel` · `slowdns` · `ssh websocket` ·
`ssh payload` · `ssh tunnel` · `openvpn` · `udp gateway` · `port hopping` ·
`web panel` · `telegram panel` · `ubuntu 22.04` · `ubuntu 24.04` · `ubuntu 26.04` · `free autoscript` · `no password`
