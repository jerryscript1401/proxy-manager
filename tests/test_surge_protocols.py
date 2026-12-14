import base64
import json
import unittest
from urllib.parse import quote

from proxy_manager.nodes import parse_nodes, surge_conversion, to_surge

ID = "00000000-0000-4000-a000-000000000001"
REALITY_KEY = "g9tX60N8g3_gotD3wFeHTXf_Jl33ltCYqd0-5A_nxXQ"


class SurgeProtocols(unittest.TestCase):
    def assertExports(self, uri, parts):
        nodes = parse_nodes(uri)
        self.assertEqual(len(nodes), 1)
        body = to_surge(nodes[0])
        self.assertIsNotNone(body)
        for part in parts:
            self.assertIn(part, body)
        return body

    def test_vless_reality_vision_and_transports(self):
        base = f"vless://{ID}@node.example.org:443"
        reality = self.assertExports(
            base + f"?security=reality&sni=cdn.example.org&pbk={REALITY_KEY}&sid=1234&flow=xtls-rprx-vision",
            ["vless, node.example.org, 443", f"username={ID}", f"reality-public-key={REALITY_KEY}",
             "reality-short-id=1234", "flow=xtls-rprx-vision", "sni=cdn.example.org"],
        )
        self.assertNotIn("tls=true", reality)
        self.assertExports(base + "?type=ws&host=ws.example.org&path=%2Fedge&security=tls",
                           ["ws=true", "ws-path=/edge", "ws-headers=Host:ws.example.org", "tls=true"])
        self.assertExports(base + "?type=grpc&authority=grpc.example.org&mode=multi&serviceName=fast&security=tls",
                           ["grpc=true", "grpc-service-name=fast", "grpc-mode=multi", "grpc-authority=grpc.example.org"])
        extra = quote('{"xPaddingBytes":"10-99","noGRPCHeader":true}')
        self.assertExports(base + f"?type=xhttp&host=http.example.org&path=%2Fsplit&mode=stream-up&security=tls&extra={extra}",
                           ["xhttp=true", "xhttp-host=http.example.org", "xhttp-path=/split", "xhttp-mode=stream-up",
                            "xhttp-padding-bytes=10-99", "xhttp-no-grpc-header=true"])
        self.assertExports(base + "?type=httpupgrade&path=%2Fup&security=tls",
                           ["ws=true", "ws-http-upgrade=true", "ws-path=/up"])
        uri = base + f"?security=reality&pbk={REALITY_KEY}&type=ws"
        self.assertIsNone(to_surge(parse_nodes(uri)[0]))
        self.assertEqual(parse_nodes(base + "?security=obsolete"), [])
        xhttp_custom = quote('{"downloadSettings":{"address":"down.example.org"}}')
        self.assertIsNone(to_surge(parse_nodes(base + f"?type=xhttp&extra={xhttp_custom}")[0]))

    def test_quic_and_anytls(self):
        self.assertExports(f"tuic://{ID}:sample@node.example.org:443?alpn=h3&sni=node.example.org",
                           ["tuic-v5, node.example.org, 443", f"uuid={ID}", "password=sample", 'alpn="h3"'])
        self.assertExports("tuic://sample-token@node.example.org:443", ["tuic, node.example.org, 443", "token=sample-token"])
        self.assertExports("hy2://sample@node.example.org:443,5000-6000?obfs=salamander&obfs-password=example",
                           ["hysteria2, node.example.org, 443", "port-hopping=443;5000-6000", "salamander-password=example"])
        self.assertExports("anytls://sample@node.example.org:443?alpn=h2%2Chttp%2F1.1",
                           ["anytls, node.example.org, 443", "password=sample", 'alpn="h2,http/1.1"'])

    def test_obfs_password_ssh_and_trojan_upgrade(self):
        self.assertExports("ss://aes-128-gcm:sample@node.example.org:443?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dexample.org",
                           ["encrypt-method=aes-128-gcm", "obfs=tls", "obfs-host=example.org"])
        self.assertExports("snell://sample@node.example.org:443?version=4", ["snell, node.example.org, 443", "psk=sample", "version=4"])
        self.assertExports("ssh://user:sample@node.example.org", ["ssh, node.example.org, 22", "username=user", "password=sample"])
        self.assertExports("trojan://sample@node.example.org:443?type=httpupgrade",
                           ["trojan, node.example.org, 443", "ws-http-upgrade=true"])

    def test_external_policies_remain_explicit(self):
        body = "external, localhost, 1080"
        self.assertEqual(parse_nodes("[Proxy]\nThird party = " + body), [])
        self.assertIsNone(to_surge({"name": "Cached", "surge": body}))

    def test_vmess_cipher_aliases_legacy_and_share_links(self):
        data = {"v": "2", "ps": "Test", "id": ID, "add": "node.example.org", "port": 443,
                "aid": "0", "scy": "none", "net": "ws", "path": "/test", "tls": "tls"}
        uri = "vmess://" + base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
        self.assertExports(uri, ["encrypt-method=aes-128-gcm", "vmess-aead=true", "ws=true", "tls=true"])
        authority = base64.urlsafe_b64encode(f"chacha20-poly1305:{ID}@node.example.org:443".encode()).decode().rstrip("=")
        self.assertExports("vmess://" + authority + "?obfs=websocket&tls=1",
                           ["encrypt-method=chacha20-ietf-poly1305", "vmess-aead=true", "ws=true", "tls=true"])
        self.assertExports(f"vmess://{ID}@node.example.org:443?aid=16&scy=zero", ["vmess-aead=false", "encrypt-method=aes-128-gcm"])

    def test_anytls_and_vmess_yaml_scalar_compatibility(self):
        source = f"""
proxies:
  - {{name: VMess, type: VMess, server: fixture.example.org, port: "443", uuid: "{ID}", alterId: "0", cipher: chacha20-ietf-poly1305, network: ws, ws-opts: {{path: /test, max-early-data: 0, early-data-header-name: Sec-WebSocket-Protocol}}}}
  - {{name: AnyTLS numeric, type: AnyTLS, server: fixture.example.org, port: "443", password: 0042, ech-opts: {{enable: false}}}}
  - {{name: AnyTLS punctuation, type: anytls, server: fixture.example.org, port: 443, password: ' leading, "quote" trailing ', alpn: "h2,http/1.1"}}
"""
        vmess, numeric, punctuation = parse_nodes(source)
        self.assertIn("encrypt-method=chacha20-ietf-poly1305", to_surge(vmess))
        self.assertIn("ws-path=/test", to_surge(vmess))
        self.assertIn("password=0042", to_surge(numeric))
        self.assertEqual(numeric["mihomo"]["password"], "0042")
        export = to_surge(punctuation)
        self.assertIn('alpn="h2,http/1.1"', export)
        restored = parse_nodes("[Proxy]\nRestored = " + export)[0]
        self.assertEqual(restored["mihomo"]["password"], ' leading, "quote" trailing ')

    def test_anytls_sni_ip_and_escaped_uri_password(self):
        self.assertExports("anytls://test%2Cone@[2001:db8::123]/?sni=2001:db8::123",
                           ['password="test,one"', "sni=off"])
        self.assertExports("anytls://test@example.org/?sni=192.0.2.20",
                           ["sni=off", "server-cert-verify-name=192.0.2.20"])

    def test_transport_aliases_and_disabled_scalar_options(self):
        fixture = f"""
proxies:
  - {{name: AnyTLS, type: anytls, server: example.org, port: 443, password: test, network: tls, smux: {{enabled: "false"}}, ech-opts: {{enable: "false"}}}}
  - {{name: VMess, type: vmess, server: example.org, port: 443, uuid: "{ID}", alterId: null, network: httpupgrade, ws-opts: {{path: /edge}}}}
"""
        anytls, vmess = parse_nodes(fixture)
        self.assertIn("password=test", to_surge(anytls))
        self.assertIn("ws-http-upgrade=true", to_surge(vmess))
        self.assertIn("vmess-aead=true", to_surge(vmess))

    def test_reasons_use_fixed_keys(self):
        fixture = f"""
proxies:
  - {{name: AnyTLS, type: anytls, server: example.org, port: 443, password: synthetic, smux: {{enabled: true}}}}
  - {{name: VMess, type: vmess, server: example.org, port: 443, uuid: "{ID}", network: grpc}}
  - {{name: Pin, type: anytls, server: example.org, port: 443, password: synthetic, fingerprint: synthetic-invalid-pin}}
"""
        self.assertEqual([surge_conversion(node) for node in parse_nodes(fixture)], [
            (None, "smux"), (None, "transport"), (None, "fingerprint"),
        ])

    def test_unsupported_options_do_not_get_downgraded(self):
        yaml = """
proxies:
  - {name: Mieru, type: mieru, server: node.example.org, port: 443}
  - {name: Hysteria, type: hysteria, server: node.example.org, port: 443}
  - {name: SS, type: ss, cipher: 2022-blake3-chacha20-poly1305, password: sample, server: node.example.org, port: 443}
  - {name: TLS, type: anytls, fingerprint: invalid, password: sample, server: node.example.org, port: 443}
"""
        self.assertEqual([to_surge(node) for node in parse_nodes(yaml)], [None] * 4)
