import os
import unittest
from unittest.mock import patch
from uuid import UUID

import yaml

from proxy_manager.models import Profile, RuleReference, RuleSet
from proxy_manager.render import profile_file
from proxy_manager.rule_conflicts import find_rule_conflicts
from proxy_manager.rule_import import materialize_rules, parse_rule_provider, parse_ruleset, surge_match
from proxy_manager.store import Store
from support import Client

CLASSICAL = """payload:
  - DOMAIN-SUFFIX,example.org
  - IP-CIDR,203.0.113.21/24,no-resolve
  - GEOSITE,openai
  - DST-PORT,443-445
  - AND,((DOMAIN,www.example.org),(NETWORK,TCP))
"""

PAIR = RuleReference(mihomo_url="https://files.example.invalid/clash.yaml",
                     surge_url="https://files.example.invalid/surge.list", refresh_minutes=5)
PAIR_MIHOMO = ["DOMAIN,one.example.org", "DOMAIN-SUFFIX,example.net"]
PAIR_SURGE = ["DOMAIN-SUFFIX,example.net", "USER-AGENT,Surge*", "DOMAIN,one.example.org"]


class RuleProviders(unittest.TestCase):
    def test_paired_import_checks_containment_and_preserves_both_orders(self):
        upstream = {PAIR.mihomo_url: yaml.safe_dump({"payload": PAIR_MIHOMO}),
                    PAIR.surge_url: "\n".join(PAIR_SURGE)}
        spec = RuleSet(name="Pair", paired_import=PAIR).model_dump(mode="json")
        with patch("proxy_manager.rule_import.download", side_effect=lambda url, _: upstream[url]):
            self.assertEqual(materialize_rules(spec), {"mihomo": PAIR_MIHOMO, "surge": PAIR_SURGE})
            upstream[PAIR.surge_url] = "DOMAIN,one.example.org\n"
            with self.assertRaisesRegex(ValueError, "未包含全部"):
                materialize_rules(spec)
            upstream[PAIR.surge_url] = "\n".join(PAIR_SURGE + ["URL-REGEX,unsafe,extra"])
            with self.assertRaisesRegex(ValueError, "第 4 项"):
                materialize_rules(spec)
        with patch("proxy_manager.rule_import.download", side_effect=ValueError("订阅大小超过 4 MiB")):
            with self.assertRaisesRegex(ValueError, "4 MiB"):
                materialize_rules(spec)

    def test_paired_import_falls_back_in_place_only_for_the_over_limit_client(self):
        rule_id = UUID(int=1)
        profile = Profile(name="Capped", routes=[
            {"rule": {"match": "DOMAIN,first.example.org"}, "policy": "DIRECT"},
            {"ruleset": rule_id, "policy": "REJECT"},
            {"rule": {"match": "DOMAIN,last.example.org"}, "policy": "DIRECT"},
        ])
        rulesets = {rule_id: RuleSet(name="Pair", paired_import=PAIR)}
        snapshots = {rule_id: {"mihomo": PAIR_MIHOMO, "surge": PAIR_SURGE}}
        with patch("proxy_manager.render.MAX_IMPORTED_PROFILE_RULES", 2):
            mihomo = yaml.safe_load(profile_file(profile, [], rulesets, "mihomo", snapshots=snapshots))
            surge = profile_file(profile, [], rulesets, "surge", snapshots=snapshots)
        self.assertEqual(mihomo["rules"][1:3], [rule + ",REJECT" for rule in PAIR_MIHOMO])
        self.assertEqual(surge.split("[Rule]\n", 1)[1].splitlines()[1],
                         f"RULE-SET,{PAIR.surge_url},REJECT,update-interval=300")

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
    def test_paired_import_uses_server_snapshots_for_profiles_and_backup(self):
        client = Client()
        client.wait()
        client.login()
        store = Store(os.environ["DATABASE_URL"])
        snapshot = {"mihomo": PAIR_MIHOMO, "surge": PAIR_SURGE}
        spec = RuleSet(name="Inline pair fixture", paired_import=PAIR)
        rule_id = store.save("ruleset", spec, loader=lambda _: snapshot)
        self.addCleanup(store.delete, rule_id, 1)
        rows = {row["id"]: row for row in client.request("/api/documents")}
        self.assertEqual(rows[str(rule_id)]["rule_count"], 3)
        profile_id = client.request("/api/documents/profile", 201, "POST", {
            "name": "Profile with inline pair", "routes": [{"ruleset": str(rule_id), "policy": "DIRECT"}],
        })["id"]
        self.addCleanup(store.delete, UUID(profile_id), 1)
        path = f"/api/documents/{profile_id}/preview"
        self.assertEqual(yaml.safe_load(client.request(path + "/mihomo")["text"])["rules"],
                         [*(rule + ",DIRECT" for rule in PAIR_MIHOMO), "MATCH,DIRECT"])
        self.assertEqual(client.request(path + "/surge")["text"].split("[Rule]\n", 1)[1].splitlines(),
                         [*(rule + ",DIRECT" for rule in PAIR_SURGE), "FINAL,DIRECT"])
        backup = client.request("/api/backup")
        backup["documents"] = [doc for doc in backup["documents"] if doc["id"] in {str(rule_id), profile_id}]
        self.assertEqual(client.request("/api/backup", 200, "POST", backup), {"restored": 0, "skipped": 2})
        with store.connection() as conn:
            conn.execute("UPDATE documents SET checked_at = now() - interval '6 minutes' WHERE id = %s", (rule_id,))
        self.assertIn(rule_id, {row["id"] for row in store.due()})
        self.assertIsNone(store.refresh(rule_id, None, scheduled=True, rule_loader=lambda _: snapshot))
        self.assertNotIn(rule_id, {row["id"] for row in store.due()})
        binary = PAIR.model_dump(mode="json") | {"format": "mrs", "behavior": "domain"}
        self.assertEqual(client.request("/api/rulesets/inline-check", 200, "POST", binary), {"eligible": False})

    def test_referenced_urls_are_rendered_in_place_without_fetching(self):
        client = Client()
        client.wait()
        client.login()
        store = Store(os.environ["DATABASE_URL"])
        spec = RuleSet(name="Large referenced rule set", url="https://files.example.invalid/import.yaml",
                       refresh_minutes=0, import_format="mihomo")
        rule_id = store.save("ruleset", spec, loader=lambda _: ["DOMAIN,old.example.org"])
        self.addCleanup(store.delete, rule_id, 2)
        ruleset_path = f"/api/documents/{rule_id}"
        token = client.request(ruleset_path + "/share/rotate", 200, "PUT")["share"]
        self.assertEqual(yaml.safe_load(Client().request(f"/s/{token}/mihomo.yaml")), {
            "payload": ["DOMAIN,old.example.org"],
        })
        mihomo_url = "https://files.example.invalid/mihomo.yaml"
        surge_url = "https://files.example.invalid/surge.list?source=proxy-rule"
        ref = {"mihomo_url": mihomo_url, "surge_url": surge_url, "refresh_minutes": 1440}
        client.request(f"/api/documents/ruleset/{rule_id}?revision=1", 200, "PUT", {
            "name": spec.name, "reference": ref,
        })
        row, _ = store.export(document_id=rule_id)
        self.assertIsNone(row["rule_snapshot"])
        self.assertIsNone(row["share"])
        self.assertNotIn(rule_id, {item["id"] for item in store.due()})

        # Older testing builds could have stored a token on a reference.
        with store.connection() as conn:
            conn.execute("UPDATE documents SET share = %s WHERE id = %s", (UUID(token), rule_id))
        client.request(ruleset_path + "/share/rotate", 404, "PUT")
        for target, extension in (("mihomo", "yaml"), ("surge", "list")):
            client.request(ruleset_path + "/preview/" + target, 404)
            Client().request(f"/s/{token}/{target}.{extension}", 404)

        profile_id = client.request("/api/documents/profile", 201, "POST", {
            "name": "Referenced URL profile",
            "routes": [
                {"rule": {"match": "DOMAIN,first.example.org"}, "policy": "DIRECT"},
                {"ruleset": str(rule_id), "policy": "REJECT", "no_resolve": True},
                {"rule": {"match": "DOMAIN,next.example.org"}, "policy": "DIRECT"},
                {"ruleset": str(rule_id), "policy": "DIRECT"},
            ],
        })["id"]
        self.addCleanup(store.delete, UUID(profile_id), 1)
        path = f"/api/documents/{profile_id}"
        rendered = yaml.safe_load(client.request(path + "/preview/mihomo")["text"])
        provider, = rendered["rule-providers"]
        self.assertEqual(rendered["rule-providers"][provider], {
            "type": "http", "behavior": "classical", "format": "yaml", "interval": 86400,
            "url": mihomo_url, "path": f"./rule-providers/{provider}.yaml",
        })
        self.assertEqual(rendered["rules"], [
            "DOMAIN,first.example.org,DIRECT", f"RULE-SET,{provider},REJECT,no-resolve",
            "DOMAIN,next.example.org,DIRECT", f"RULE-SET,{provider},DIRECT", "MATCH,DIRECT",
        ])
        surge = client.request(path + "/preview/surge")["text"].split("[Rule]\n", 1)[1]
        self.assertEqual(surge.splitlines(), [
            "DOMAIN,first.example.org,DIRECT", f"RULE-SET,{surge_url},REJECT,update-interval=86400,no-resolve",
            "DOMAIN,next.example.org,DIRECT", f"RULE-SET,{surge_url},DIRECT,update-interval=86400", "FINAL,DIRECT",
        ])
        profile_token = client.request(path + "/share/rotate", 200, "PUT")["share"]
        self.assertEqual(yaml.safe_load(Client().request(f"/s/{profile_token}/mihomo.yaml")), rendered)
        self.assertIn(f"RULE-SET,{surge_url}", Client().request(f"/s/{profile_token}/surge.conf"))
        backup = client.request("/api/backup")
        document = next(item for item in backup["documents"] if item["id"] == str(rule_id))
        self.assertEqual(document["spec"]["reference"]["mihomo_url"], mihomo_url)
        self.assertIsNone(document["snapshot"])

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
