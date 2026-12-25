"""Web SSH/OpenVPN layout: no explanations, .ovpn on OpenVPN page,
SSH payloads behind a collapsed dropdown (2026-12-23 screenshots)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import web_panel as wp  # noqa: E402

DOMAIN = "vpn.example.com"
STATE = {"domain": DOMAIN, "ssh": [], "xray": [], "hysteria": []}
ACCT = {"name": "zk", "expiry": "2027-01-19", "ip_limit": 5,
        "used_bytes": 1, "quota_bytes": 0}


class Layout(unittest.TestCase):
    def setUp(self):
        self._url = wp.manage.download_url
        self._ip = wp.manage.server_ipv4
        wp.manage.download_url = (
            lambda state: "https://%s/clients-T/" % DOMAIN)
        wp.manage.server_ipv4 = lambda: "203.0.113.10"

    def tearDown(self):
        wp.manage.download_url = self._url
        wp.manage.server_ipv4 = self._ip

    def test_ssh_account_payload_dropdown_no_ovpn_no_notes(self):
        html = wp.account_page({"csrf": "x"}, dict(STATE), "ssh",
                               dict(ACCT))
        self.assertIn("<details>", html)
        self.assertNotIn("<details open", html)
        self.assertIn("<summary", html)
        self.assertIn(wp.manage.ssh_ws_payload(DOMAIN), html)
        self.assertIn(wp.manage.ssh_any_payload(DOMAIN), html)
        self.assertNotIn("client-udp.ovpn", html)
        self.assertNotIn("client-443.ovpn", html)
        self.assertNotIn(wp.manage.openvpn_payload(DOMAIN, 443), html)
        self.assertIn('href="/protocols/openvpn"', html)
        self.assertNotIn("Reserved first paths", html)
        self.assertNotIn("Quota counts", html)
        self.assertIn("1194", html)
        self.assertIn("443 TLS", html)
        self.assertIn("80 plain", html)

    def test_openvpn_account_no_files_here(self):
        html = wp.account_page({"csrf": "x"}, dict(STATE), "openvpn",
                               dict(ACCT))
        self.assertNotIn("client-udp.ovpn", html)
        self.assertNotIn(wp.manage.openvpn_payload(DOMAIN, 443), html)
        self.assertIn('href="/protocols/openvpn"', html)
        self.assertNotIn("Reserved first paths", html)
        self.assertNotIn("Quota counts", html)

    def test_openvpn_page_has_all_files_and_payloads(self):
        html = wp.protocol_page({"csrf": "x"}, dict(STATE), "openvpn")
        for name in ("client-udp.ovpn", "client-tcp.ovpn",
                     "client-443.ovpn", "client-80.ovpn"):
            self.assertIn(name, html)
        self.assertIn(wp.manage.openvpn_payload(DOMAIN, 443), html)
        self.assertIn(wp.manage.openvpn_payload(DOMAIN, 80), html)
        self.assertNotIn("Shared profiles", html)


if __name__ == "__main__":
    unittest.main()
