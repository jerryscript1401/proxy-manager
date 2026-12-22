import os
import unittest
from unittest.mock import patch
from uuid import UUID

import yaml

from proxy_manager.models import Profile, RuleReference, RuleSet, Source
from proxy_manager.nodes import parse_nodes
from proxy_manager.render import TEST_URL, select_nodes
from proxy_manager.rule_import import materialize_rules
from proxy_manager.store import Store
from support import Client

PAIR = RuleReference(mihomo_url="https://example.invalid/mihomo.yaml?v=1&client=mihomo",
                     surge_url="https://example.invalid/surge.list?v=1&client=surge", refresh_minutes=5)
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

    def test_smart_groups_reject_child_groups(self):
        with self.assertRaisesRegex(ValueError, "请先移除子策略组"):
            Profile(name="Smart", groups=[{"name": "Nodes"},
                                         {"name": "Smart", "mode": "smart", "member_groups": ["Nodes"]}])

    def test_relay_dependency_must_exist_and_cannot_form_a_cycle(self):
        landing = {"name": "Landing", "relay_group": "Jump"}
        with self.assertRaisesRegex(ValueError, "第一跳必须选择一个中继跳板"):
            Profile(name="Invalid relay", groups=[{"name": "Jump"}, landing])
        with self.assertRaisesRegex(ValueError, "策略组不能循环引用"):
            Profile(name="Cyclic relay", groups=[
                {"name": "Jump", "mode": "relay", "member_groups": ["Landing"]}, landing,
            ])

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
    def test_smart_group_uses_target_mode_and_remains_a_routing_policy(self):
        store = Store(os.environ["DATABASE_URL"])
        client = Client()
        client.wait()
        client.login()
        source_id = store.save("source", Source(name="Smart source", text=NODES), loader=lambda _: parse_nodes(NODES))
        self.addCleanup(store.delete, source_id, 1)
        profile = client.request("/api/documents/profile", 201, "POST", {
            "name": "Smart profile",
            "sources": [str(source_id)],
            "groups": [
                {"name": "Singapore", "mode": "smart", "filters": {"include": ["SG"]},
                 "interval": 420, "direct": True, "reject": True},
                {"name": "AI", "include_nodes": False, "member_groups": ["Singapore"], "direct": False},
                {"name": "Empty", "mode": "smart", "filters": {"include": ["Unknown"]}},
                {"name": "Provider", "mode": "smart", "include_nodes": False,
                 "surge_policy_path": "https://example.invalid/nodes.list",
                 "mihomo_provider": "https://example.invalid/nodes.yaml"},
            ],
            "routes": [{"rule": {"match": "DOMAIN,chatgpt.com"}, "policy": "AI"}],
        })["id"]
        self.addCleanup(store.delete, UUID(profile), 1)
        path = f"/api/documents/{profile}/preview"
        surge = client.request(path + "/surge")
        self.assertIn("Singapore = smart, SG, SG (2)\n", surge["text"])
        self.assertIn("AI = select, Singapore\n", surge["text"])
        self.assertIn("Empty = select, DIRECT\n", surge["text"])
        self.assertIn("Provider = smart, policy-path=https://example.invalid/nodes.list, update-interval=3600", surge["text"])
        self.assertEqual(surge["empty_smart_groups"], ["Empty"])
        self.assertIn("DOMAIN,chatgpt.com,AI", surge["text"])
        mihomo = yaml.safe_load(client.request(path + "/mihomo")["text"])
        groups = {group["name"]: group for group in mihomo["proxy-groups"]}
        self.assertEqual(groups["Singapore"], {"name": "Singapore", "type": "url-test",
                         "proxies": ["SG", "SG (2)"], "url": TEST_URL, "interval": 420})
        self.assertEqual(groups["AI"]["proxies"], ["Singapore"])
        self.assertEqual(groups["Provider"]["type"], "url-test")
        self.assertTrue(groups["Provider"]["use"])
        self.assertIn("DOMAIN,chatgpt.com,AI", mihomo["rules"])

    def test_relay_group_exports_independent_landing_policies(self):
        client = Client()
        client.wait()
        client.login()
        first = client.request("/api/documents/source", 201, "POST", {
            "name": "Relay fixture", "text": "trojan://test@first.example.org:443#First",
        })["id"]
        self.addCleanup(client.request, f"/api/documents/{first}?revision=1", 204, "DELETE")
        egress = client.request("/api/documents/source", 201, "POST", {
            "name": "Landing fixture", "text": "http://test:test@landing.example.org:8080#Exit",
        })["id"]
        self.addCleanup(client.request, f"/api/documents/{egress}?revision=1", 204, "DELETE")
        profile = client.request("/api/documents/profile", 201, "POST", {
            "name": "Relay and landing", "sources": [first], "fallback": "Landing",
            "groups": [
                {"name": "Jump", "mode": "relay"},
                {"name": "Landing", "relay_group": "Jump", "sources": [egress],
                 "member_groups": ["Jump"], "direct": False},
                {"name": "Plain exit", "sources": [egress], "direct": False},
                {"name": "Empty jump", "mode": "relay", "filters": {"include": ["Missing"]}},
                {"name": "Empty landing", "relay_group": "Jump", "sources": [egress],
                 "mode": "url-test", "filters": {"include": ["Missing"]}},
            ],
        })["id"]
        path = f"/api/documents/{profile}"
        self.addCleanup(client.request, path + "?revision=1", 204, "DELETE")
        surge = client.request(path + "/preview/surge")
        self.assertEqual(surge["nodes"], 3)
        self.assertIn("Jump = select, First\n", surge["text"])
        self.assertIn("Landing = select, Jump, Exit (via Jump)\n", surge["text"])
        self.assertIn("Plain exit = select, Exit\n", surge["text"])
        self.assertIn("Empty jump = select, REJECT\n", surge["text"])
        self.assertIn("Empty landing = select, REJECT\n", surge["text"])
        self.assertRegex(surge["text"], r"(?m)^Exit \(via Jump\) = http, landing\.example\.org, 8080, .*underlying-proxy=Jump$")
        self.assertEqual(surge["text"].count("underlying-proxy="), 1)

        mihomo = client.request(path + "/preview/mihomo")
        self.assertEqual(mihomo["nodes"], 3)
        config = yaml.safe_load(mihomo["text"])
        proxies = {proxy["name"]: proxy for proxy in config["proxies"]}
        groups = {group["name"]: group["proxies"] for group in config["proxy-groups"]}
        self.assertEqual(proxies["Exit (via Jump)"]["dialer-proxy"], "Jump")
        self.assertNotIn("dialer-proxy", proxies["Exit"])
        self.assertEqual(groups["Landing"], ["Jump", "Exit (via Jump)"])
        self.assertEqual(groups["Empty jump"], ["REJECT"])
        self.assertEqual(groups["Empty landing"], ["REJECT"])
        self.assertEqual(config["rules"][-1], "MATCH,Landing")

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
        manual_id = store.save("ruleset", RuleSet(name="Manual rules", rules=[{"match": "DOMAIN,manual.example"}]))
        self.addCleanup(store.delete, manual_id, 1)
        profile = client.request("/api/documents/profile", 201, "POST", {
            "name": "Debug profile",
            "sources": [str(source_id)],
            "groups": [{"name": "Singapore", "filters": {"include": ["SG"]}, "direct": False},
                       {"name": "AI", "include_nodes": False, "member_groups": ["Singapore"], "direct": False}],
            "routes": [{"rule": {"match": "DOMAIN,chatgpt.com"}, "policy": "AI"},
                       {"ruleset": str(ruleset_id), "policy": "AI", "no_resolve": True},
                       {"ruleset": str(manual_id), "policy": "DIRECT"}],
            "raw_mihomo": """external-controller-secret: app-secret
proxies:
  - {name: RawNode, type: socks5, server: raw.private.example, port: 1080, password: raw-secret}
proxy-providers:
  RawProvider:
    type: http
    url: https://nodes.private.example/mihomo.yaml
    header: {Authorization: [provider-secret]}
proxy-groups:
  - {name: RawGroup, type: select, proxies: [RawNode], use: [RawProvider]}
rules:
  - DOMAIN,raw.example,RawGroup
""",
            "raw_surge": """[General]
external-controller-access = app-secret
[Proxy]
RawNode = socks5, raw.private.example, 1080, password=raw-secret
[Proxy Group]
RawGroup = select, RawNode, policy-path=https://nodes.private.example/surge.list
[Rule]
DOMAIN,raw.example,RawGroup
DOMAIN-SET,https://rules.example.invalid/domains.txt,RawGroup
RULE-SET,file:///private/rules.list,RawGroup
""",
        })["id"]
        self.addCleanup(store.delete, UUID(profile), 1)
        path = f"/api/documents/{profile}"
        Client().request(path + "/debug/mihomo", 401)
        for target, filename in (("surge", "debug-surge.conf"), ("mihomo", "debug-mihomo.yaml")):
            download_path = path + f"/debug/{target}?download=1"
            Client().request(download_path, 401)
            with client.opener.open(client.base + download_path, timeout=10) as response:
                self.assertEqual(response.headers.get_content_type(), "text/plain")
                self.assertEqual(response.headers["Content-Disposition"], f'attachment; filename="{filename}"')
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                file_text = response.read().decode("utf-8")
            data = client.request(path + f"/debug/{target}")["text"]
            self.assertEqual(file_text, data)
            self.assertIn("DOMAIN,chatgpt.com,AI", data)
            for name in ("Singapore", "RawGroup", "NODE_"):
                self.assertIn(name, data)
            for secret in ("RawNode", "secret", ".private.example", "file:///private/"):
                self.assertNotIn(secret, data)
            if target == "surge":
                self.assertIn("AI = select, Singapore", data)
                self.assertIn(f"RULE-SET,{PAIR.surge_url},AI", data)
                self.assertIn("DOMAIN-SET,https://rules.example.invalid/domains.txt,RawGroup", data)
                self.assertIn("RULE-SET,REDACTED_RULESET_1,RawGroup", data)
            else:
                config = yaml.safe_load(data)
                self.assertNotIn("proxies", config)
                self.assertEqual(config["proxy-groups"][1]["proxies"], ["Singapore"])
                self.assertEqual(config["proxy-providers"]["RawProvider"], {"type": "http"})
                self.assertEqual(config["rule-providers"][f"proxy-manager-{ruleset_id}"]["url"], PAIR.mihomo_url)
        preview = client.request(path + "/preview/mihomo")
        self.assertEqual(preview["reference_fallbacks"], [spec.name])
        self.assertIsNone(store.refresh(ruleset_id, None, rule_loader=lambda _: {"mihomo": ["DOMAIN,example.org"]}))
        self.assertIn("DOMAIN,example.org,AI", client.request(path + "/preview/mihomo")["text"])
        self.assertIn(PAIR.surge_url, client.request(path + "/preview/surge")["text"])
        self.assertIsNone(store.refresh(ruleset_id, None, rule_loader=lambda _: {
            "mihomo": ["DOMAIN,example.org"], "surge": ["DOMAIN,example.net"],
        }))
        _, related = store.export(document_id=UUID(profile), prefer_rule_references=True)
        self.assertIsNone(related[ruleset_id]["rule_snapshot"])
        for target, domain, filename in (("surge", "example.net", "debug-reference-surge.conf"),
                                         ("mihomo", "example.org", "debug-reference-mihomo.yaml")):
            debug_path = path + f"/debug/{target}"
            inline = client.request(debug_path + "?rules=inline")["text"]
            self.assertIn(f"DOMAIN,{domain},AI", inline)
            download_path = debug_path + "?download=1&rules=reference"
            Client().request(download_path, 401)
            with client.opener.open(client.base + download_path, timeout=10) as response:
                self.assertEqual(response.headers["Content-Disposition"], f'attachment; filename="{filename}"')
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                reference = response.read().decode("utf-8")
            self.assertNotIn(domain, reference)
            for secret in ("RawNode", "secret", ".private.example", "file:///private/"):
                self.assertNotIn(secret, reference)
            if target == "surge":
                rule = f"RULE-SET,{PAIR.surge_url},AI,update-interval=300,no-resolve"
            else:
                config = yaml.safe_load(reference)
                provider = f"proxy-manager-{ruleset_id}"
                self.assertEqual(config["rule-providers"][provider],
                                 {"type": "http", "behavior": "classical", "format": "yaml",
                                  "interval": 300, "url": PAIR.mihomo_url})
                rule = f"RULE-SET,{provider},AI,no-resolve"
            self.assertLess(reference.index("DOMAIN,chatgpt.com,AI"), reference.index(rule))
            self.assertLess(reference.index(rule), reference.index("DOMAIN,raw.example,RawGroup"))
            self.assertIn(f"DOMAIN,{domain},AI", client.request(path + f"/preview/{target}")["text"])
        for target in ("surge", "mihomo"):
            debug_path = path + f"/debug/{target}"
            subset = client.request(debug_path + "?rules=reference&ruleset_selection=1:01&include_groups=false")["text"]
            self.assertNotIn("RULE-SET," + (PAIR.surge_url if target == "surge" else f"proxy-manager-{ruleset_id}"), subset)
            self.assertIn("DOMAIN,manual.example,DIRECT", subset)
            self.assertIn("DOMAIN,chatgpt.com,AI", subset)
            self.assertNotIn("[Proxy Group]" if target == "surge" else "proxy-groups:", subset)
            hidden_urls = client.request(debug_path + "?rules=reference&include_rule_urls=false")["text"]
            self.assertNotIn(PAIR.surge_url if target == "surge" else PAIR.mihomo_url, hidden_urls)
            if target == "surge":
                self.assertIn("RULE-SET,REDACTED_RULESET_1,AI", hidden_urls)
                self.assertNotIn("https://rules.example.invalid/domains.txt", hidden_urls)
            else:
                provider = yaml.safe_load(hidden_urls)["rule-providers"][f"proxy-manager-{ruleset_id}"]
                self.assertNotIn("url", provider)
            client.request(debug_path + "?ruleset_selection=99:01", 409)
        backup = client.request("/api/backup")
        backup["documents"] = [row for row in backup["documents"] if row["id"] == str(ruleset_id)]
        self.assertEqual(client.request("/api/backup", 200, "POST", backup), {"restored": 0, "skipped": 1})
        self.assertEqual(store.refresh(ruleset_id, None, rule_loader=fail), "Download failed")
        self.assertIn(PAIR.mihomo_url, client.request(path + "/preview/mihomo")["text"])
