import base64
import io
import os
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode
from uuid import UUID

import yaml

from proxy_manager.fetch import connect_public, download
from proxy_manager.models import Profile, Source
from proxy_manager.nodes import parse_nodes, to_surge
from proxy_manager.render import node_file, profile_file, select_nodes
from proxy_manager.rename import renamed_node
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
                connect_public(("upstream.example.org", 443), 1)


    def test_http_transport_uses_pinned_resolution_and_preserves_user_agent(self):
        payload = b"trojan://fixture@proxy.example.org:443#Test"
        wire = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload
        stream = Mock()
        stream.makefile.return_value = io.BytesIO(wire)
        address = ("93.184.215.14", 80)
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", address)]) as lookup, patch("socket.socket", return_value=stream):
            self.assertEqual(download("http://upstream.example.org/list?format=clash", "clash-verge/v2.5.2"), payload.decode())
        lookup.assert_called_once_with("upstream.example.org", 80, type=1)
        stream.connect.assert_called_once_with(address)
        request = stream.sendall.call_args.args[0]
        self.assertIn(b"GET /list?format=clash HTTP/1.1", request)
        self.assertIn(b"User-Agent: clash-verge/v2.5.2", request)


class Profiles(unittest.TestCase):
    def test_replace_node_flags_using_country_names_codes_and_overrides(self):
        source = Source(name="Nodes", text=NODES, remove_flags=True, add_flags=True, flag_overrides=[
            {"pattern": "SPECIAL-?", "region": "nz"},
            {"pattern": "special-*", "region": "GB"},
        ])
        pairs = {
            "🇨🇳 HK01": "🇭🇰 HK01",
            "🇭🇰 臺灣 02": "🇹🇼 臺灣 02",
            "SGP-02": "🇸🇬 SGP-02",
            "us-01": "🇺🇸 us-01",
            "英国🇭🇰 07": "🇬🇧 英国 07",
            "罗马尼亚": "🇷🇴 罗马尼亚",
            "CL 01": "🇨🇱 CL 01",
            "Frankfurt": "🇩🇪 Frankfurt",
            "HND01": "🇭🇳 HND01",
            "🇭🇰 special-7": "🇳🇿 special-7",
            "special-12": "🇬🇧 special-12",
            "Relay-7 🇹🇼": "🇹🇼 Relay-7",
            "Relay-8 🇯🇵🇰🇷": "Relay-8",
            "Premium in service": "Premium in service",
        }
        for original, expected in pairs.items():
            with self.subTest(original=original):
                self.assertEqual(renamed_node(original, source, []), expected)
        keep_flags = source.model_copy(update={"remove_flags": False})
        self.assertEqual(renamed_node("🇯🇵 HK01", keep_flags, []), "🇯🇵 HK01")
        with self.assertRaisesRegex(ValueError, "两位国家或地区代码"):
            Source(name="Nodes", text=NODES, flag_overrides=[{"pattern": "*HK*", "region": "ZZ"}])

    def test_manual_policy_groups_can_use_builtins_without_proxy_nodes(self):
        profile = Profile(name="Policies", groups=[
            {"name": "禁止访问", "include_nodes": False, "direct": False, "reject": True},
            {"name": "全球直连", "include_nodes": False},
            {"name": "节点选择", "include_nodes": False, "member_groups": ["全球直连", "禁止访问"], "reject": True},
        ])
        surge = profile_file(profile, [], {}, "surge")
        self.assertIn("禁止访问 = select, REJECT\n", surge)
        self.assertIn("全球直连 = select, DIRECT\n", surge)
        self.assertIn("节点选择 = select, 全球直连, 禁止访问, DIRECT, REJECT\n", surge)
        mihomo = yaml.safe_load(profile_file(profile, [], {}, "mihomo"))
        self.assertEqual({group["name"]: group["proxies"] for group in mihomo["proxy-groups"]}, {
            "禁止访问": ["REJECT"],
            "全球直连": ["DIRECT"],
            "节点选择": ["全球直连", "禁止访问", "DIRECT", "REJECT"],
        })

    def test_batch_renaming_and_nested_groups_in_both_exports(self):
        source_id = UUID(int=1)
        source = Source(name="Regional nodes", text=NODES, remove_flags=True, filters={"prefix": "[Lab] "},
                        name_replacements=[{"pattern": r"^香港 (\d+)$", "replacement": "HK-$1"},
                                           {"pattern": r"^HK-(\d+)$", "replacement": "🇭🇰 RENAMED-$1"}])
        upstream = {"id": source_id, "spec": source.model_dump(mode="json"), "nodes": parse_nodes(
            NODES.replace("香港 1", "🇨🇳 香港 1")
        )}
        profile = Profile(
            name="Regional traffic", sources=[source_id], fallback="节点选择",
            groups=[
                {"name": "节点选择", "include_nodes": False, "member_groups": ["手动切换", "香港节点"], "direct": False},
                {"name": "香港节点", "mode": "url-test", "filters": {"include": ["*香港 1"]}},
                {"name": "手动切换", "member_groups": ["香港节点"], "filters": {"include": ["*日本*"]}, "direct": False},
            ],
        )
        renamed = "_Lab_ 🇭🇰 RENAMED-1"
        for target in ("surge", "mihomo"):
            with self.subTest(target=target):
                nodes, _, _ = select_nodes([upstream], target)
                self.assertIn(renamed, node_file(nodes, target))
                self.assertFalse(any("🇨🇳" in node["name"] for node in nodes))
                output = profile_file(profile, nodes, {}, target)
                if target == "surge":
                    self.assertIn("节点选择 = select, 手动切换, 香港节点\n", output)
                    self.assertIn(f"香港节点 = url-test, {renamed}, interval=300", output)
                    self.assertIn("手动切换 = select, 香港节点, _Lab_ 日本 1", output)
                else:
                    groups = {group["name"]: group["proxies"] for group in yaml.safe_load(output)["proxy-groups"]}
                    self.assertEqual(groups["节点选择"], ["手动切换", "香港节点"])
                    self.assertEqual(groups["香港节点"], [renamed])
                    self.assertEqual(groups["手动切换"], ["香港节点", "_Lab_ 日本 1"])

    def test_validates_nested_group_references_and_rename_patterns(self):
        for members, error in ((["A"], "循环引用"), (["Missing"], "不存在"),
                               (["B", "B"], "重复"), (["B"], "循环引用")):
            with self.subTest(members=members), self.assertRaisesRegex(ValueError, error):
                Profile(name="Invalid", groups=[{"name": "A", "member_groups": members},
                                               {"name": "B", "member_groups": ["A"]}])
        for pattern, replacement, error in (("[", "", "正则表达式无效"), ("(HK)", "$2", "不存在的捕获组")):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, error):
                Source(name="Invalid", text=NODES, name_replacements=[
                    {"pattern": pattern, "replacement": replacement},
                ])

    def test_native_external_providers_and_raw_sections(self):
        profile = Profile.model_validate({
            "name": "Providers",
            "groups": [{
                "name": "Remote",
                "mode": "load-balance",
                "mihomo_provider": "https://example.org/remote.yaml",
                "surge_policy_path": "https://example.org/remote.list",
                "provider_interval": 7200,
            }],
            "raw_surge": """[General]
loglevel = warning
[Host]
mesh.example.org = 100.64.0.1
[Rule]
DOMAIN,mesh.example.org,Remote
FINAL,REJECT
""",
            "raw_mihomo": """dns:
  enable: true
proxy-providers:
  extra:
    type: inline
    payload: []
rules:
  - DOMAIN,mesh.example.org,Remote
  - MATCH,REJECT
""",
        })
        surge = profile_file(profile, [], {}, "surge")
        self.assertIn("Remote = load-balance, interval=300, policy-path=https://example.org/remote.list, update-interval=7200", surge)
        self.assertEqual(surge.count("[General]"), 1)
        self.assertIn("loglevel = warning", surge)
        self.assertNotIn("loglevel = notify", surge)
        self.assertIn("[Host]\nmesh.example.org = 100.64.0.1", surge)
        self.assertIn("DOMAIN,mesh.example.org,Remote\nFINAL,REJECT", surge)
        self.assertNotIn("remote.yaml", surge)
        clash = yaml.safe_load(profile_file(profile, [], {}, "mihomo"))
        (provider,) = clash["proxy-groups"][0]["use"]
        self.assertEqual(clash["proxy-providers"][provider]["url"], "https://example.org/remote.yaml")
        self.assertEqual(clash["proxy-providers"][provider]["interval"], 7200)
        self.assertIn("extra", clash["proxy-providers"])
        self.assertTrue(clash["dns"]["enable"])
        self.assertEqual(clash["rules"], ["DOMAIN,mesh.example.org,Remote", "MATCH,REJECT"])
        self.assertNotIn("remote.list", str(clash))

    def test_removed_legacy_provider_does_not_remove_routing(self):
        spec = {
            "name": "Legacy cleanup",
            "groups": [{"name": "AI", "direct": True,
                        "mihomo_provider": "https://example.org/remote.yaml",
                        "surge_policy_path": "https://example.org/remote.list",
                        "provider_interval": 7200}],
            "routes": [{"rule": {"match": "DOMAIN-SUFFIX,chatgpt.com"}, "policy": "AI"}],
        }
        # Removing one legacy reference leaves the other client and routing intact.
        spec["groups"][0]["surge_policy_path"] = ""
        profile = Profile.model_validate(spec)
        surge = profile_file(profile, [], {}, "surge")
        self.assertNotIn("policy-path=", surge)
        self.assertIn("DOMAIN-SUFFIX,chatgpt.com,AI", surge)
        clash = yaml.safe_load(profile_file(profile, [], {}, "mihomo"))
        (provider,) = clash["proxy-groups"][0]["use"]
        self.assertEqual(clash["proxy-providers"][provider]["url"], "https://example.org/remote.yaml")
        self.assertIn("DOMAIN-SUFFIX,chatgpt.com,AI", clash["rules"])

        spec["groups"][0]["mihomo_provider"] = ""
        profile = Profile.model_validate(spec)
        clash = yaml.safe_load(profile_file(profile, [], {}, "mihomo"))
        self.assertNotIn("proxy-providers", clash)
        self.assertNotIn("use", clash["proxy-groups"][0])
        self.assertEqual(clash["proxy-groups"][0]["proxies"], ["DIRECT"])
        self.assertIn("DOMAIN-SUFFIX,chatgpt.com,AI", clash["rules"])

    def test_raw_config_rejects_invalid_structure_and_conflicting_names(self):
        with self.assertRaisesRegex(ValueError, "有效的 YAML"):
            Profile(name="Test", raw_mihomo="dns: [")
        with self.assertRaisesRegex(ValueError, "节标题"):
            Profile(name="Test", raw_surge="loglevel = warning")
        with self.assertRaisesRegex(ValueError, "策略名称重复"):
            Profile.model_validate({"name": "Test", "groups": [{"name": "Remote"}],
                                    "raw_surge": "[Proxy]\nremote = https, example.org, 443"})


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
        self.assertEqual((surge["nodes"], surge["unsupported"]), (3, 0))
        self.assertIn("_Lab_ 香港 2 = vless, vless.example.org, 443, username=00000000-0000-0000-0000-000000000001", surge["text"])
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
        for origin in (anonymous.base, "https://proxy.example.test:8443"):
            managed = f"/s/{token}/surge.conf?" + urlencode({"managed": origin})
            self.assertEqual(
                anonymous.request(managed),
                f"#!MANAGED-CONFIG {origin}{managed} interval=3600 strict=false\n\n" + surge["text"],
            )
        bad_origin = urlencode({"managed": "https://proxy.example.test/path"})
        anonymous.request(f"/s/{token}/surge.conf?{bad_origin}", 422)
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

    def test_group_upstreams_override_profile_defaults(self):
        client = Client()
        client.wait()
        client.login()
        sources = {}
        for name in ("DefaultSource", "OverrideOne", "OverrideTwo"):
            source = client.request("/api/documents/source", 201, "POST", {
                "name": name, "text": f"trojan://fixture@{name.lower()}.example.org:443#{name}",
            })["id"]
            sources[name] = source
            self.addCleanup(client.request, f"/api/documents/{source}?revision=1", 204, "DELETE")

        profile = {
            "name": "Profile source defaults",
            "sources": [sources["DefaultSource"]],
            "groups": [
                {"name": "Inherited", "direct": False},
                {"name": "Explicit", "direct": False, "sources": [sources["OverrideOne"], sources["OverrideTwo"]]},
                {"name": "Only children", "include_nodes": False, "member_groups": ["Explicit"],
                 "direct": False, "sources": [sources["OverrideOne"]]},
            ],
        }
        endpoint = "/api/documents/profile"
        client.request(endpoint, 422, "POST", {**profile, "groups": [{
            "name": "Broken source", "sources": ["b7faec00-47eb-4e26-b361-a293ffb45d2b"],
        }]})
        profile_id = client.request(endpoint, 201, "POST", profile)["id"]
        path = f"/api/documents/{profile_id}"
        self.addCleanup(client.request, path + "?revision=1", 204, "DELETE")
        surge = client.request(path + "/preview/surge")["text"]
        self.assertIn("Inherited = select, DefaultSource\n", surge)
        self.assertIn("Explicit = select, OverrideOne, OverrideTwo\n", surge)
        self.assertIn("Only children = select, Explicit\n", surge)
        mihomo = client.request(path + "/preview/mihomo")["text"]
        self.assertEqual({group["name"]: group["proxies"] for group in yaml.safe_load(mihomo)["proxy-groups"]}, {
            "Inherited": ["DefaultSource"], "Explicit": ["OverrideOne", "OverrideTwo"], "Only children": ["Explicit"],
        })
        token = client.request(path + "/share/rotate", method="PUT")["share"]
        self.assertEqual(Client().request(f"/s/{token}/surge.conf"), surge)
        self.assertEqual(Client().request(f"/s/{token}/mihomo.yaml"), mihomo)
        client.request(f'/api/documents/{sources["OverrideOne"]}?revision=1', 422, "DELETE")

    def test_invalid_source_never_saves_or_replaces(self):
        client = Client()
        client.wait()
        client.login()
        endpoint = "/api/documents/source"
        bad_name = "Invalid source should not persist"
        for _ in range(3):
            client.request(endpoint, 422, "POST", {"name": bad_name, "text": "not a subscription"})
        client.request(endpoint, 422, "POST", {"name": bad_name, "url": "http://127.0.0.1/unavailable"})
        rows = client.request("/api/documents")
        self.assertNotIn(bad_name, {row["spec"]["name"] for row in rows})
        valid = {"name": "Valid source stays saved", "text": NODES}
        doc_id = client.request(endpoint, 201, "POST", valid)["id"]
        client.request(endpoint + f"/{doc_id}?revision=1", 422, "PUT", {**valid, "text": "invalid replacement"})
        row = next(row for row in client.request("/api/documents") if row["id"] == doc_id)
        self.assertEqual(row["revision"], 1)
        self.assertEqual(row["spec"]["text"], NODES)
        self.assertEqual(row["node_count"], 4)

    def test_surge_preview_exports_ech_for_the_reported_node_mix(self):
        client = Client()
        client.wait()
        client.login()
        config = base64.b64encode(b"\x00\x08\xfe\x0d\x00\x04\xff\xff\xff\xff").decode()
        def ech_options():
            return {"server": "example.org", "ech-opts": {"enable": True, "config": config}}

        nodes = [{**ech_options(), "type": "anytls", "name": f"AnyTLS {i}", "port": 14000 + i, "password": "fixture"}
                 for i in range(28)]
        nodes.extend({**ech_options(), "type": "vmess", "name": f"VMess {i}", "port": 15000 + i,
                      "tls": True, "uuid": "00000000-0000-4000-a000-000000000001"} for i in range(2))
        result = client.request("/api/documents/source", 201, "POST", {
            "name": "ECH preview fixture", "text": yaml.safe_dump({"proxies": nodes}),
        })
        path = f"/api/documents/{result['id']}/preview"
        surge = client.request(path + "/surge")
        self.assertEqual((surge["nodes"], surge["unsupported"]), (30, 0))
        self.assertEqual(surge["text"].count(f"ech-config={config}"), 30)
        self.assertIn("AnyTLS 27 = anytls", surge["text"])
        self.assertIn("VMess 1 = vmess", surge["text"])
        self.assertEqual(surge["unsupported_reasons"], {})
        mihomo = client.request(path + "/mihomo")
        self.assertEqual(len(yaml.safe_load(mihomo["text"])["proxies"]), 30)

    def test_cached_subscription_reparses_after_upgrade(self):
        if not os.getenv("DATABASE_URL"):
            self.skipTest("requires PostgreSQL")
        client = Client()
        client.wait()
        client.login()
        store = Store(os.environ["DATABASE_URL"])
        uri = """trojan://fixture@proxy.example.org:443#Old
anytls://test%2Cpw@proxy.example.org:443#Restored
vless://00000000-0000-4000-a000-000000000001@proxy.example.org:443?type=grpc#Unsupported"""
        source_id = store.save("source", Source(name="Upgrade fixture", text=uri),
                               loader=lambda _spec: parse_nodes(uri.splitlines()[0]))
        remote_id = store.save("source", Source(name="Manual only", url="https://example.org/", refresh_minutes=0))
        self.addCleanup(store.delete, source_id, 1)
        self.addCleanup(store.delete, remote_id, 1)
        with store.connection() as conn:
            conn.execute("UPDATE documents SET parser_version = 0 WHERE id = %s", (source_id,))
        due = {row["id"] for row in store.due()}
        self.assertIn(source_id, due)
        self.assertNotIn(remote_id, due)
        self.assertIsNone(store.refresh(source_id, lambda spec: parse_nodes(spec["text"]), scheduled=True))
        self.assertNotIn(source_id, {row["id"] for row in store.due()})
        preview = client.request(f"/api/documents/{source_id}/preview/surge")
        self.assertIn("Restored = anytls", preview["text"])
        self.assertEqual(preview["unsupported_protocols"], {"vless": 1})
        self.assertEqual(preview["unsupported_reasons"], {"vless": {"grpc": 1}})
        self.assertEqual(preview["unsupported"], 1)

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
