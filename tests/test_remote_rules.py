import os
import unittest
from uuid import UUID

import yaml

from proxy_manager.models import RuleSet
from proxy_manager.rule_conflicts import find_rule_conflicts
from proxy_manager.rule_import import parse_rule_provider, parse_ruleset, surge_match
from proxy_manager.store import Store
from support import Client

CLASSICAL = """payload:
  - DOMAIN-SUFFIX,example.org
  - IP-CIDR,203.0.113.21/24,no-resolve
  - GEOSITE,openai
  - DST-PORT,443-445
  - AND,((DOMAIN,www.example.org),(NETWORK,TCP))
"""


class RuleProviders(unittest.TestCase):
    def test_import_by_client_format(self):
        google = "payload:\n  - google-ohttp-relay-safebrowsing.fastly-edge.com\n  - +.google.com\n"
        for source_format in ("auto", "mihomo"):
            with self.subTest(source_format=source_format):
                self.assertEqual(parse_ruleset(google, source_format), [
                    "DOMAIN,google-ohttp-relay-safebrowsing.fastly-edge.com", "DOMAIN-SUFFIX,google.com",
                ])
                self.assertEqual(parse_ruleset(CLASSICAL, source_format), parse_rule_provider(CLASSICAL, "classical"))
                self.assertEqual(parse_ruleset("payload: [2001:db8::/32]", source_format), ["IP-CIDR6,2001:db8::/32"])
        with self.assertRaisesRegex(ValueError, "Surge 规则集使用纯文本"):
            parse_ruleset(google, "surge")
        ports = "// Surge\nDEST-PORT,443\nIP-CIDR,203.0.113.0/24,no-resolve\n"
        for source_format in ("auto", "surge"):
            with self.subTest(source_format=source_format):
                rules = parse_ruleset(ports, source_format)
                self.assertEqual(rules, ["DST-PORT,443", "IP-CIDR,203.0.113.0/24,no-resolve"])
                self.assertEqual([surge_match(rule) for rule in rules], ports.splitlines()[1:])

    def test_plain_text_domain_suffix_requires_explicit_format_when_ambiguous(self):
        domains = "chat.example.net\n.example.org\n"
        self.assertEqual(parse_ruleset(domains, "surge"), ["DOMAIN,chat.example.net", "DOMAIN-SUFFIX,example.org"])
        self.assertEqual(parse_ruleset(domains, "mihomo"), [
            "DOMAIN,chat.example.net", r"DOMAIN-REGEX,(?i)^(?:[^.]+\.)+example\.org$",
        ])
        with self.assertRaisesRegex(ValueError, "匹配含义不同"):
            parse_ruleset(domains, "auto")
        with self.assertRaisesRegex(ValueError, "第 2 项"):
            parse_ruleset("DOMAIN,x.example\nDOMAIN,y.example,DIRECT\n", "surge")

    def test_formats_and_surges_supported_subset(self):
        rules = parse_rule_provider(CLASSICAL, "classical")
        self.assertEqual(rules[1], "IP-CIDR,203.0.113.0/24,no-resolve")
        self.assertEqual(rules[-1], "AND,((DOMAIN,www.example.org),(NETWORK,TCP))")
        self.assertEqual([surge_match(rule) for rule in rules], [
            "DOMAIN-SUFFIX,example.org", "IP-CIDR,203.0.113.0/24,no-resolve", None, "DEST-PORT,443-445", None,
        ])
        self.assertEqual(parse_rule_provider("example.org\n+.example.net\n*.example.com\n", "domain"), [
            "DOMAIN,example.org", "DOMAIN-SUFFIX,example.net", r"DOMAIN-REGEX,(?i)^[^.]+\.example\.com$",
        ])
        self.assertEqual(parse_rule_provider("payload: [2001:db8::/32]", "ipcidr"), ["IP-CIDR6,2001:db8::/32"])

    def test_rejects_empty_malformed_and_rules_with_policies_or_references(self):
        for value in ("payload: []", "payload: &x [*x]", "payload: [true]", "DOMAIN,x.example,DIRECT",
                      "RULE-SET,other", "MATCH,DIRECT", "AND,((DOMAIN,x.example))"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_rule_provider(value, "classical")

    def test_ordered_overlaps(self):
        rules = [
            "DOMAIN,chat.example.org,DIRECT",
            "DOMAIN-SUFFIX,example.org,REJECT",
            "DOMAIN,www.example.org,DIRECT",
            "DOMAIN,WWW.EXAMPLE.ORG.,REJECT",
            "IP-CIDR,203.0.113.0/24,REJECT,no-resolve",
            "IP-CIDR,203.0.113.5/32,DIRECT",
            "IP-CIDR,203.0.113.5/32,DIRECT,no-resolve",
        ]
        result = find_rule_conflicts(rules, ["Exceptions", "Remote"])
        self.assertEqual([(entry["relation"], entry["earlier"]["position"], entry["later"]["position"])
                          for entry in result["entries"]],
                         [("partial", 1, 2), ("shadowed", 2, 3), ("duplicate", 2, 4), ("shadowed", 5, 7)])
        self.assertEqual(result["entries"][1]["earlier"]["source"], "Remote")


@unittest.skipUnless(os.getenv("DATABASE_URL"), "requires PostgreSQL")
class RemoteRulesHTTP(unittest.TestCase):
    def test_large_surge_file_is_served_as_a_mihomo_provider(self):
        client = Client()
        client.wait()
        client.login()
        store = Store(os.environ["DATABASE_URL"])
        spec = RuleSet(name="Large rule set", url="https://example.org/privacy.list",
                       import_format="surge", refresh_minutes=0)
        rules = [f"DOMAIN-SUFFIX,host-{index}.example.org" for index in range(39_935)]
        rules.append("IP-CIDR,203.0.113.0/24,no-resolve")
        upstream = "\n".join(rules)
        rule_id = store.save("ruleset", spec, loader=lambda data: parse_ruleset(upstream, data["import_format"]))
        self.addCleanup(store.delete, rule_id, 1)

        share = client.request(f"/api/documents/{rule_id}/share/rotate", 200, "PUT")["share"]
        provider = yaml.safe_load(Client().request(f"/s/{share}/mihomo.yaml"))
        self.assertEqual(provider, {"payload": rules})

    def test_profile_inlines_last_good_and_refreshed_snapshot(self):
        client = Client()
        client.wait()
        client.login()
        store = Store(os.environ["DATABASE_URL"])
        spec = RuleSet(name="Community rules fixture", url="https://example.org/rules.yaml", refresh_minutes=5)

        def fail(_spec):
            return parse_rule_provider("payload: [false]", "classical")

        with self.assertRaises(ValueError):
            store.save("ruleset", spec, loader=fail)
        self.assertFalse(any(row["spec"]["name"] == spec.name for row in store.list()))
        rule_id = store.save("ruleset", spec, loader=lambda _spec: parse_rule_provider(CLASSICAL, "classical"))
        self.addCleanup(store.delete, rule_id, 1)
        profile = client.request("/api/documents/profile", 201, "POST", {
            "name": "Remote rule profiles",
            "groups": [{"name": "AI"}],
            "routes": [{"rule": {"match": "DOMAIN,chat.example.org"}, "policy": "DIRECT"},
                       {"ruleset": str(rule_id), "policy": "AI"}],
        })["id"]
        path = f"/api/documents/{profile}"
        self.addCleanup(store.delete, UUID(profile), 1)

        preview = client.request(path + "/preview/surge")
        self.assertIn("IP-CIDR,203.0.113.0/24,AI,no-resolve", preview["text"])
        self.assertIn("DEST-PORT,443-445,AI", preview["text"])
        self.assertNotIn("GEOSITE", preview["text"])
        self.assertEqual({item["type"] for item in preview["skipped_rules"]}, {"GEOSITE", "AND"})
        self.assertEqual(preview["rule_conflicts"]["entries"][0]["relation"], "partial")

        share = client.request(path + "/share/rotate", 200, "PUT")["share"]
        mihomo_path = f"/s/{share}/mihomo.yaml"
        file = yaml.safe_load(client.request(mihomo_path))
        self.assertIn("GEOSITE,openai,AI", file["rules"])
        self.assertNotIn("rule-providers", file)
        self.assertNotIn(spec.url, str(file))
        error = store.refresh(rule_id, None, rule_loader=fail)
        self.assertIn("第 1 项", error)
        self.assertEqual(yaml.safe_load(client.request(mihomo_path)), file)

        with store.connection() as conn:
            conn.execute("UPDATE documents SET checked_at = now() - interval '6 minutes' WHERE id = %s", (rule_id,))
        self.assertIn(rule_id, {item["id"] for item in store.due()})
        self.assertIsNone(store.refresh(rule_id, None, scheduled=True, rule_loader=lambda _spec: ["DOMAIN,new.example.net"]))
        self.assertNotIn(rule_id, {item["id"] for item in store.due()})
        self.assertIn("DOMAIN,new.example.net,AI", yaml.safe_load(client.request(mihomo_path))["rules"])
        self.assertIn("DOMAIN,new.example.net,AI", client.request(f"/s/{share}/surge.conf"))
