import base64
import os
import unittest
from unittest.mock import patch
from uuid import UUID

import yaml

from proxy_manager.fetch import connect_public
from proxy_manager.models import Source
from proxy_manager.nodes import parse_nodes, to_surge
from proxy_manager.store import Store
from support import Client

NODES = """proxies:
  - {name: '香港 1', type: ss, server: hk.example.org, port: 443, cipher: aes-128-gcm, password: fixture}
  - {name: '日本 1', type: trojan, server: jp.example.org, port: 443, password: fixture}
  - {name: '香港 Info', type: ss, server: ignored.example.org, port: 443, cipher: aes-128-gcm, password: fixture}
  - {name: '香港 2', type: vless, server: vless.example.org, port: 443, uuid: 00000000-0000-0000-0000-000000000001}
"""


class Nodes(unittest.TestCase):
    def test_uri_and_surge_parse(self):
        auth = base64.urlsafe_b64encode(b"aes-128-gcm:fixture").decode().rstrip("=")
        body = f"ss://{auth}@ss.example.org:8388#HK\ntrojan://fixture@trojan.example.org:443#JP"
        nodes = parse_nodes(base64.b64encode(body.encode()).decode())
        self.assertEqual([node["name"] for node in nodes], ["HK", "JP"])
        self.assertIn("encrypt-method=aes-128-gcm", to_surge(nodes[0]))
        self.assertIn("trojan, trojan.example.org", to_surge(nodes[1]))
        source = "[General]\nloglevel = notify\n[Proxy]\nTest = ss, hk.example.org, 443, encrypt-method=aes-128-gcm, password=fixture\n[Rule]\nFINAL,DIRECT"
        nodes = parse_nodes(source)
        self.assertEqual(nodes[0]["mihomo"]["type"], "ss")
        self.assertEqual(len(nodes), 1)
        with self.assertRaises(ValueError):
            parse_nodes("proxies: &tree [*tree]")

    def test_local_dns_response_is_rejected(self):
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaisesRegex(ValueError, "公网"):
                connect_public("upstream.example.org", 443, 1)


class Integration(unittest.TestCase):
    def test_document_paths_and_export(self):
        client = Client()
        client.wait()
        self.assertIn("Proxy Manager", client.request("/"))
        client.request("/api/documents", 401)
        client.request("/api/login", 403, "POST", {}, marker=False)
        client.login()
        source = {"name": "Test source", "text": NODES, "filters": {"exclude": ["*Info*"], "prefix": "[Lab] "}}
        result = client.request("/api/documents/source", 201, "POST", source)
        self.assertIsNone(result["problem"])
        source_id = result["id"]
        result = client.request("/api/documents/ruleset", 201, "POST", {
            "name": "Test rules",
            "rules": [
                {"scope": "common", "match": "DOMAIN-SUFFIX,example.org"},
                {"scope": "surge", "match": "URL-REGEX,^https://example.org"},
                {"scope": "mihomo", "match": "DST-PORT,443"},
            ],
        })
        ruleset_id = result["id"]
        client.request("/api/documents/profile", 422, "POST", {
            "name": "Bad profile", "sources": ["b7faec00-47eb-4e26-b361-a293ffb45d2b"],
        })
        profile = {
            "name": "Persisted dual profile",
            "sources": [source_id],
            "groups": [
                {"name": "Hong Kong", "filters": {"include": ["*香港*"]}, "direct": False},
                {"name": "Japan", "mode": "fallback", "filters": {"include": ["*日本*"]}},
            ],
            "routes": [
                {"ruleset": ruleset_id, "policy": "Hong Kong"},
                {"rule": {"match": "IP-CIDR,203.0.113.0/24"}, "policy": "REJECT", "no_resolve": True},
            ],
            "fallback": "Japan",
        }
        profile_id = client.request("/api/documents/profile", 201, "POST", profile)["id"]
        path = f"/api/documents/{profile_id}"
        surge = client.request(path + "/preview/surge")
        self.assertEqual((surge["nodes"], surge["unsupported"]), (2, 1))
        self.assertIn("Hong Kong = select, _Lab_ 香港 1", surge["text"])
        self.assertIn("URL-REGEX,^https://example.org,Hong Kong", surge["text"])
        self.assertIn("IP-CIDR,203.0.113.0/24,REJECT,no-resolve", surge["text"])
        self.assertIn("FINAL,Japan", surge["text"])
        self.assertNotIn("DST-PORT", surge["text"])
        mihomo = client.request(path + "/preview/mihomo")
        config = yaml.safe_load(mihomo["text"])
        self.assertEqual(config["proxy-groups"][0]["proxies"], ["_Lab_ 香港 1", "_Lab_ 香港 2"])
        self.assertIn("DST-PORT,443,Hong Kong", config["rules"])
        self.assertNotIn("URL-REGEX", mihomo["text"])
        self.assertEqual(config["rules"][-1], "MATCH,Japan")
        anonymous = Client()
        token = client.request(path + "/share/rotate", method="PUT")["share"]
        self.assertEqual(anonymous.request(f"/s/{token}/mihomo.yaml"), mihomo["text"])
        self.assertEqual(anonymous.request(f"/s/{token}/surge.conf"), surge["text"])
        client.request(path + "/share/rotate", method="PUT")
        anonymous.request(f"/s/{token}/surge.conf", 404)
        current = client.request(path + "/share/rotate", method="PUT")["share"]
        client.request(path + "/share/disable", method="PUT")
        anonymous.request(f"/s/{current}/surge.conf", 404)
        rule_token = client.request(f"/api/documents/{ruleset_id}/share/rotate", method="PUT")["share"]
        rule_yaml = yaml.safe_load(anonymous.request(f"/s/{rule_token}/mihomo.yaml"))
        self.assertEqual(rule_yaml["payload"], ["DOMAIN-SUFFIX,example.org", "DST-PORT,443"])
        self.assertIn("URL-REGEX", anonymous.request(f"/s/{rule_token}/surge.list"))
        client.request(f"/api/documents/{source_id}?revision=1", 422, "DELETE")
        client.request(f"/api/documents/profile/{profile_id}?revision=1", method="PUT", data=profile)
        client.request(f"/api/documents/profile/{profile_id}?revision=1", 422, "PUT", profile)

    def test_refresh_keeps_last_good_and_rejects_stale_write(self):
        if not os.getenv("DATABASE_URL"):
            self.skipTest("requires PostgreSQL")
        Client().wait()
        store = Store(os.environ["DATABASE_URL"])
        data = Source(name="Refresh exercise", url="https://example.org", refresh_minutes=0)
        doc_id = store.save("source", data)
        self.addCleanup(store.delete, doc_id, 2)
        self.assertIsNone(store.refresh(doc_id, lambda _spec: parse_nodes(NODES)))

        def failure(_spec):
            raise ValueError("fixture failure")

        self.assertEqual(store.refresh(doc_id, failure), "fixture failure")
        row, _ = store.export(document_id=doc_id)
        self.assertEqual(len(row["nodes"]), 4)
        self.assertIsNotNone(row["refreshed_at"])
        self.assertEqual(row["problem"], "fixture failure")

        def concurrent_save(_spec):
            store.save("source", data.model_copy(update={"url": "https://new.example.org"}), doc_id, 1)
            return parse_nodes(NODES)

        self.assertIn("订阅已修改", store.refresh(doc_id, concurrent_save))
        row, _ = store.export(document_id=UUID(str(doc_id)))
        self.assertIsNone(row["nodes"])
