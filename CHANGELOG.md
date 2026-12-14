# Changelog

Released versions of unified-vps-panel, newest first. The machine-readable
list the update check uses is [versions.json](versions.json); how a version
gets there is in [RELEASING.md](RELEASING.md).

## 1.0.2

- **gRPC on 443 and 80, as well as 2053.** VMess, VLESS and Trojan
  cards now carry **gRPC TLS 443**, **gRPC 80** and the existing
  **gRPC TLS 2053** links, in that order on every panel; Shadowsocks
  gains no gRPC, and no WS link, path or port changed. HAProxy still
  routes by the decrypted first line, never by ALPN: on 80 and 443
  only, a first line that is exactly the HTTP/2 client preface
  (`PRI * HTTP/2.0`) goes to a loopback nginx h2c server (10008, the
  same measured 512k per-stream window as 2053) instead of SSH, and
  it is checked last, after every reserved WS/ACME/download path, so
  no existing connection waits longer or routes differently. That
  preface is the one honest loss to "any payload" on those two ports.
  443 advertises `http/1.1,h2` in that order: ALPN is server
  preference, so browsers, downloads and payload apps offering both
  keep http/1.1 exactly as before and only h2-only gRPC clients
  negotiate h2. gRPC links are port-specific (no gRPC on
  8443/2096/2087/8080/8880), and port 80 has no TLS, which the cards
  say plainly. Real client addresses now reach Xray on every gRPC
  route -- HAProxy PROXY v2 or the 2053 peer, written by nginx over
  any client-supplied `X-Forwarded-For`, trusted by the loopback-only
  inbounds -- so gRPC IP limits count the real network instead of
  loopback. Whether a given phone app imports the plain-80 or
  VMess `alpn=h2` link is that app's decision; the server side is
  the same Xray gRPC inbound on all three ports.
- **Two measured SSH/Xray boosters, and no booster toggle.** An audit
  that benchmarked the folklore list found two real things. First,
  nginx's `http2_body_preread_size` is also the HTTP/2 per-stream
  receive window it advertises, and its 64k default capped a single
  Xray gRPC upload at about 3.3 Mbit/s at 150 ms; the gRPC server now
  sets **512k** (measured with real Xray through this nginx shape:
  3.32 to 24.4 Mbit/s single-stream upload at 150 ms / 100 Mbit/s,
  download unchanged, because that window is the phone client's).
  512k rather than 1m/2m bounds a hostile connection's window on a
  1 GB box. Second, **`initcwnd 20`** on the one main-table default
  route per family, IPv4 and IPv6: about one round trip saved on
  every new TCP connection the server sends on (Xray download starts,
  TLS first flights), nothing steady-state and never idle ping. The
  existing route is replayed field for field -- gateway, dev, proto,
  metric, src, onlink, locks, RA expiry -- multiple, multipath or
  custom defaults and an operator's own initcwnd are left alone, the
  boot unit applies it and the enforce timer repairs a late or
  renewed DHCP/RA route, and a failure can fail neither boot nor
  install. Nothing is written to netplan/networkd, so uninstall or
  rollback simply stops reapplying it. Sniffing, Dropbear behind
  SSH-WS, buffer sizes, mux, early data, TFO, MSS clamping, ECN,
  CAKE and NOTRACK were all measured or checked and deliberately not
  changed; initrwnd measured no effect at all.
- **UDP 53 stops doing per-query work it never needed, 1231 becomes the
  MTU default, and conntrack doubles.** No "booster" toggle: stock
  DNSTT has no turbo flag, BBR does not touch its UDP leg, and 1232 was
  already the size competitors label super fast. What was real was
  measured on a live 1-vCPU box. The multiplexer's DNS validation ran
  per byte in Python (about 70 microseconds a query); the same strict
  contract at C speed is about 11-13, with no classification
  difference over the equivalence tests. DNSTT also had one backend
  socket per resolver source port -- about 1,700 live for one phone,
  plus a loopback conntrack entry a query. It now shares one socket:
  the DNS ID is rewritten to one unique among pending queries, the
  original ID, client and question are kept for 5 s in a bounded
  table, and late, duplicate or mismatched replies are dropped.
  Together that measured 429 to 243 microseconds of mux CPU a DNSTT
  exchange (-43%) and 805 file descriptors to 6. Hysteria2 keeps its
  per-client sockets exactly, so QUIC is unchanged, and a DNSTT flood
  can no longer reach the mapping cap at all. Proven before shipping
  with the real pinned dnstt-server and two simultaneous
  dnstt-clients whose every query arrived from a fresh source port
  carrying the same DNS ID: 512 KiB echoed each way per session,
  hashes matching, FORMERR and a backend restart included. **1231
  is the default** because a real resolver class advertises exactly
  1231 (6,805 rejected queries on one box at 1232); it costs 1 byte a
  response, **1232** stays available where resolvers allow it, and an
  explicitly saved MTU is never overridden (published v1.0.1 saved
  none, so existing installs get 1231).
  Conntrack goes 32768 to 65536 with 16384 hash buckets where the
  kernel accepts them, after one phone was measured at 27,120
  entries; exempting UDP 53 from conntrack entirely is the bigger
  step and waits for a throwaway box to prove the firewall change.
  Speed still belongs to the resolver and the phone app: query rate,
  loss and how many resolvers the app uses at once are not server
  settings, and no number is promised here.
- **Connect latency: the fixed quiet waits are gone.** A complete
  any-payload header block is answered after a 20 ms grace instead of
  500 ms of quiet, and a keyless SSH-WebSocket payload with nothing
  pipelined after 50 ms instead of 400 ms (measured on loopback before
  the change: 508 and 416 ms median). Pipelined blocks in one write,
  the last Sec-WebSocket-Key, split blocks discarded until the SSH
  banner, and malformed payloads with no blank line (still the full
  quiet window) all behave as before. Dropbear is connected before the
  payload is read, so its spawn overlaps the handshake, and HAProxy TLS
  session resumption is on. This is connect and reconnect time, not
  throughput: the proxies already move about 1.4 Gbit/s on loopback,
  so download speed remains the carrier's and the phone app's window.
- **The coloured banner is back on OpenSSH tunnel ports.** 2222/2223
  (DNSTT included) serve the same coloured HTML banner as Dropbear;
  port 22 keeps the plain text for admin terminals. Custom and disabled
  banners need no special case.

- **DNSTT lands on OpenSSH, SSH-WS stays on Dropbear.** The DNS tunnel's
  upstream is now OpenSSH on 127.0.0.1:2223 instead of Dropbear 143;
  SSH-WebSocket, any-payload and SSH-SSL are unchanged on Dropbear.
  Same SSH accounts, quota and session limits (the watcher also knows
  OpenSSH 9.8+'s `sshd-session`, so 26.04 sessions are counted), and
  the same DNSTT domain and public key -- only the SSH host key inside
  the tunnel changes, to OpenSSH's, so an app that pinned the old one
  may ask once. Root is denied on the loopback 2223 route only
  (Dropbear allowed no root at all) and public root login is left as
  found; fail2ban now explicitly ignores loopback, and 26.04 exempts
  it from OpenSSH's per-source penalties, because every DNSTT user
  shares 127.0.0.1 and a few wrong passwords must not ban the tunnel
  for everyone. The UDP 53 multiplexer cap bug is fixed with it: one
  phone at about 655 queries a second sat exactly on the 4096 mapping
  cap, rescanning all of them per new source port. DNSTT no longer has a
  per-query socket at all (see the UDP 53 entry above), so it cannot
  reach that cap; the cap itself is unchanged for Hysteria2.
- **DNSTT MTU selector, 1231 by default, and no Dropbear in DNSTT
  screens.** DNSTT check-login and online screens showed every SSH
  session, Dropbear and OpenVPN included; they now show only OpenSSH
  sessions and say plainly that public OpenSSH on 22/2222 is included
  and the route is not separated. SSH screens, quota, session limits
  and kick are unchanged. The new **DNSTT MTU** option (terminal, Telegram and web, same
  order) offers **1231 · default**, **1232**, **1024** and **512**:
  1231 works with resolvers that advertise 1231, 1232 carries 1 byte
  more per response but queries from those resolvers are rejected,
  and 1024/512 are slower compatibility fallbacks -- never higher,
  and clients need no matching setting. The choice is
  saved in state and kept by setup, reconfigure, disable, installer
  reruns and restore; changing it restarts DNSTT only, and only when
  it changed and DNSTT is enabled. `menu dnstt mtu 512` does the same.
- **Latency and speed work, with nothing removed.** Every port, path,
  link and option is exactly where it was. How much of this a phone
  feels depends on the carrier: no server setting can empty a queue
  that forms in the carrier's own network, so this is the server
  stopping being part of the problem, not a promise of a number.
- **SSH-WebSocket stops eating the CPU.** Frame unmasking ran once per
  byte in Python on every upload; it is now one step per frame.
  TCP_NODELAY is set on both legs of the WebSocket proxies and on the
  UDP gateway (the any-payload proxy already had it; HAProxy in TCP
  mode disables Nagle itself and has no knob to write).
- **fq pacing actually reaches the network interface.** BBR was on and
  `default_qdisc=fq` was set, but the device exists before the sysctl
  file is applied, so the live interface kept the kernel's mq +
  fq_codel. The boot unit now puts fq pacing on each queue (one fq on
  a single-queue box), a rerun applies it without waiting for a
  reboot, and clearing a speed limit returns to fq. A stored speed
  limit still wins, HTB and fq_codel leaf unchanged; a custom qdisc
  tree (HTB, CAKE, a provider's own) is left alone, and a kernel
  without fq gets fq_codel back instead of a failed boot.
- **Kernel buffers sized for a far phone.** At most 256 KiB unsent per
  TCP socket, so a ping in a shared tunnel is not queued behind
  megabytes of speedtest; 16 MiB TCP autotuning ceilings; PMTU
  black-hole recovery; no slow-start restart after an idle pause; and
  1 MiB default UDP socket buffers for DNSTT and the UDP gateway.
  Ceilings, not allocations.
- **Xray resolves through a checked DNS — a security fix as much as a
  speed one.** A domain-form or sniffed target never matched the
  private-address rule before, and the outbound dialed whatever the
  resolver returned. Sniffing stays on, so a name a phone resolved at
  home is still re-resolved near the server, but routing and dialing
  now use the box's own resolver through Xray's DNS, a name with any
  private answer is blocked, and Happy Eyeballs keeps dual-stack
  names fast. The access log the IP limits read stays on.
- **nginx gRPC:** a 64k read buffer (fewer syscalls on one vCPU), 4k
  TLS records, and the shared TLS session cache Ubuntu ships none of.
- **Hysteria2 and DNSTT are deliberately not "tuned".** Hysteria2's
  default windows are already far above a phone uplink and a fixed
  server bandwidth cannot know a carrier's rate; DNSTT is never
  raised above upstream's 1232 MTU (and defaults 1 byte under it,
  above), because raising it makes carrier resolvers refuse the
  tunnel outright. Both get the kernel buffers and pacing
  above, which is the part that is real.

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
