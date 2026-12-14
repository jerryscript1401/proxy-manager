import base64
import unittest
from unittest.mock import Mock

import dns.exception
import dns.name
import dns.rdata

from proxy_manager.ech import ECHError, ECHLookup, inline_ech_config
from proxy_manager.nodes import surge_conversion

# Minimal, synthetic length-correct ECHConfigList. It represents no real server.
WIRE = b"\x00\x08\xfe\x0d\x00\x04\xff\xff\xff\xff"
CONFIG = base64.b64encode(WIRE).decode()
UUID = "00000000-0000-4000-a000-000000000001"


def make_node(kind, **options):
    proxy = {"name": "Fixture", "type": kind, "server": "node.example.org", "port": 443}
    proxy.update({"password": "fixture"} if kind == "anytls" else {"uuid": UUID, "tls": True})
    proxy.update(options)
    return {"name": proxy["name"], "mihomo": proxy}


def https(text):
    return dns.rdata.from_text("IN", "HTTPS", text)


class SurgeECH(unittest.TestCase):
    def test_inline_ech_stays_enabled_on_both_protocols(self):
        lookup = Mock(side_effect=AssertionError("Inline config needs no DNS"))
        urlsafe = base64.urlsafe_b64encode(WIRE).decode().rstrip("=")
        for kind in ("anytls", "vmess"):
            node = make_node(kind, sni="tls.example.org", **{
                "ech-opts": {"enable": True, "config": urlsafe, "query-server-name": "ignored.example.org"}
            })
            body, reason = surge_conversion(node, lookup)
            self.assertIsNone(reason)
            self.assertIn(f"ech-config={CONFIG}", body)
            self.assertIn("sni=tls.example.org", body)
            self.assertNotIn("skip-cert-verify=true", body)
        lookup.assert_not_called()

    def test_missing_inline_config_is_resolved_from_dns(self):
        query = Mock(side_effect=[
            [https("0 target.example.org.")],
            [https(f'2 . ech="{CONFIG}"'), https("1 . alpn=h2")],
        ])
        lookup = ECHLookup(resolve=query)
        anytls = make_node("anytls", sni="tls.example.org", **{
            "ech-opts": {"enable": True, "query-server-name": "QUERY.example.org"},
        })
        vmess = make_node("vmess", servername="query.example.org", **{"ech-opts": {"enable": True}})
        for node in (anytls, vmess):
            body, reason = surge_conversion(node, lookup)
            self.assertIsNone(reason)
            self.assertIn(f"ech-config={CONFIG}", body)
        body, _ = surge_conversion(anytls, lookup)
        self.assertIn("sni=tls.example.org", body)
        self.assertNotIn("target.example.org", body)
        self.assertEqual([call.args[0].to_text() for call in query.call_args_list],
                         ["query.example.org.", "target.example.org."])

    def test_resolver_failure_or_invalid_configuration_never_disables_ech(self):
        for query, expected in (
            (Mock(return_value=[https("1 . alpn=h2")]), "ech_dns_missing"),
            (Mock(side_effect=dns.exception.Timeout), "ech_dns"),
            (Mock(return_value=[https("0 node.example.org.")]), "ech_dns_alias"),
        ):
            with self.subTest(expected=expected):
                lookup = ECHLookup(resolve=query)
                node = make_node("anytls", **{"ech-opts": {"enable": True}})
                for _ in range(2):
                    self.assertEqual(surge_conversion(node, lookup), (None, expected))
                query.assert_called_once()
        malformed = make_node("anytls", **{"ech-opts": {"enable": True, "config": "invalid!"}})
        self.assertEqual(surge_conversion(malformed), (None, "ech_config"))
        truncated = base64.b64encode(WIRE[:-1]).decode()
        with self.assertRaisesRegex(ECHError, "ech_config"):
            inline_ech_config(truncated)

    def test_does_not_query_for_non_tls_or_reality_conflicts(self):
        lookup = Mock(side_effect=AssertionError("Invalid combinations need no DNS"))
        cfg = {"ech-opts": {"enable": True}}
        self.assertEqual(surge_conversion(make_node("vmess", tls=False, **cfg), lookup), (None, "ech_tls"))
        reality = {"reality-opts": {"public-key": "fixture"}}
        self.assertEqual(surge_conversion(make_node("anytls", **cfg, **reality), lookup), (None, "ech_reality"))
        self.assertEqual(surge_conversion(make_node("anytls", server="192.0.2.1", **cfg)), (None, "ech_name"))
        lookup.assert_not_called()
