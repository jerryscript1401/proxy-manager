import os
import unittest
from unittest.mock import patch
from uuid import UUID

import yaml

from proxy_manager.models import Profile, RuleReference, RuleSet, Source
from proxy_manager.nodes import parse_nodes
from proxy_manager.render import select_nodes
from proxy_manager.rule_import import materialize_rules
from proxy_manager.store import Store
from support import Client

PAIR = RuleReference(mihomo_url="https://example.invalid/mihomo.yaml",
                     surge_url="https://example.invalid/surge.list", refresh_minutes=5)
NODES = """trojan://secret-one@hk.private.example:443#HK
trojan://secret-two@sg.private.example:443#SG
trojan://secret-three@second-sg.private.example:443#SG
"""


class NodeOrdering(unittest.TestCase):
    def test_regex_order_and_numbering_with_reserved_names(self):
        row = {"id": UUID(int=1), "spec": {"name": "Source", "text": NODES}, "nodes": parse_nodes(NODES)}
        profile = Profile(name="Test", sort_patterns=["SG", "^HK"], duplicate_nodes={
            "position": "prefix", "digits": list("⓪①②③④⑤⑥⑦⑧⑨"), "separator": " ",
        })
        for target in ("surge", "mihomo"):
            nodes, _, _ = select_nodes([row], target, ["② SG"], patterns=profile.sort_patterns,
                                       duplicates=profile.duplicate_nodes)
            self.assertEqual([node["name"] for node in nodes], ["SG", "③ SG", "HK"])
            self.assertEqual(nodes[1]["origins"], [(row["id"], "SG")])

    def test_composite_fields_and_duplicate_removal_keep_first(self):
        text = NODES + "trojan://other@sg.private.example:443#Other\n"
        row = {"id": UUID(int=1), "spec": {"name": "Source", "text": text}, "nodes": parse_nodes(text)}
        profile = Profile(name="Test", duplicate_nodes={"action": "delete", "fields": ["server", "port"]})
        for target in ("surge", "mihomo"):
            nodes, _, _ = select_nodes([row], target, duplicates=profile.duplicate_nodes)
            self.assertEqual([node["name"] for node in nodes], ["HK", "SG"])

    def test_invalid_pattern_is_rejected_on_save(self):
        with self.assertRaisesRegex(ValueError, "正则表达式"):
            Profile(name="Test", sort_patterns=["("])


class AutomaticRules(unittest.TestCase):
    def test_import_falls_back_independently(self):
        spec = RuleSet(name="Auto", auto_merge=True, paired_import=PAIR).model_dump(mode="json")
        with patch("proxy_manager.rule_import.download_rules", side_effect=["payload: [DOMAIN,invalid]", "DOMAIN,surge.example"]):
            self.assertEqual(materialize_rules(spec), {"surge": ["DOMAIN,surge.example"]})
        binary = RuleReference.model_validate(PAIR.model_dump() | {"format": "mrs", "behavior": "domain"})
        spec = RuleSet(name="Binary", auto_merge=True, paired_import=binary).model_dump(mode="json")
        with patch("proxy_manager.rule_import.download_rules", return_value="DOMAIN,surge.example") as download:
            self.assertEqual(materialize_rules(spec), {"surge": ["DOMAIN,surge.example"]})
        download.assert_called_once_with(PAIR.surge_url)


@unittest.skipUnless(os.getenv("DATABASE_URL"), "requires PostgreSQL")
class ProfileDebugHTTP(unittest.TestCase):
    def test_debug_exports_and_automatic_fallback(self):
        client = Client()
        client.wait()
        client.login()
        store = Store(os.environ["DATABASE_URL"])
        source_id = store.save("source", Source(name="Debug source", text=NODES), loader=lambda _: parse_nodes(NODES))
        self.addCleanup(store.delete, source_id, 1)
        spec = RuleSet(name="Automatic rules", auto_merge=True, paired_import=PAIR)

        def fail(_):
            raise ValueError("Download failed")

        ruleset_id = store.save("ruleset", spec, loader=fail)
        self.addCleanup(store.delete, ruleset_id, 1)
        row, _ = store.export(document_id=ruleset_id)
        self.assertIsNone(row["rule_snapshot"])
        self.assertNotIn(ruleset_id, {item["id"] for item in store.due()})
        profile = client.request("/api/documents/profile", 201, "POST", {
            "name": "Debug profile",
            "sources": [str(source_id)],
            "groups": [{"name": "Singapore", "filters": {"include": ["SG"]}, "direct": False},
                       {"name": "AI", "include_nodes": False, "member_groups": ["Singapore"], "direct": False}],
            "routes": [{"rule": {"match": "DOMAIN,chatgpt.com"}, "policy": "AI"},
                       {"ruleset": str(ruleset_id), "policy": "AI"}],
            "raw_mihomo": """external-controller-secret: app-secret
proxies:
  - {name: RawNode, type: socks5, server: raw.private.example, port: 1080, password: raw-secret}
proxy-groups:
  - {name: RawGroup, type: select, proxies: [RawNode]}
""",
            "raw_surge": """[General]
external-controller-access = app-secret
[Proxy]
RawNode = socks5, raw.private.example, 1080, password=raw-secret
[Proxy Group]
RawGroup = select, RawNode
[Rule]
DOMAIN,raw.example,RawGroup
""",
        })["id"]
        self.addCleanup(store.delete, UUID(profile), 1)
        path = f"/api/documents/{profile}"
        Client().request(path + "/debug/mihomo", 401)
        for target in ("surge", "mihomo"):
            data = client.request(path + f"/debug/{target}")["text"]
            self.assertIn("DOMAIN,chatgpt.com,AI", data)
            for name in ("Singapore", "RawGroup", "NODE_"):
                self.assertIn(name, data)
            for secret in ("RawNode", "secret", ".private.example", "example.invalid"):
                self.assertNotIn(secret, data)
            if target == "surge":
                self.assertIn("AI = select, Singapore", data)
                self.assertIn("RULE-SET,REDACTED_RULESET_1,AI", data)
            else:
                config = yaml.safe_load(data)
                self.assertNotIn("proxies", config)
                self.assertEqual(config["proxy-groups"][1]["proxies"], ["Singapore"])
        preview = client.request(path + "/preview/mihomo")
        self.assertEqual(preview["reference_fallbacks"], [spec.name])
        self.assertIsNone(store.refresh(ruleset_id, None, rule_loader=lambda _: {"mihomo": ["DOMAIN,example.org"]}))
        self.assertIn("DOMAIN,example.org,AI", client.request(path + "/preview/mihomo")["text"])
        self.assertIn(PAIR.surge_url, client.request(path + "/preview/surge")["text"])
        backup = client.request("/api/backup")
        backup["documents"] = [row for row in backup["documents"] if row["id"] == str(ruleset_id)]
        self.assertEqual(client.request("/api/backup", 200, "POST", backup), {"restored": 0, "skipped": 1})
        self.assertEqual(store.refresh(ruleset_id, None, rule_loader=fail), "Download failed")
        self.assertIn(PAIR.mihomo_url, client.request(path + "/preview/mihomo")["text"])
