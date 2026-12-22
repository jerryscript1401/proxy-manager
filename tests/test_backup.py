import copy
import os
import unittest
from uuid import uuid4

import yaml

from proxy_manager.models import RuleSet
from proxy_manager.store import Store
from support import Client


class BackupMigration(unittest.TestCase):
    def test_restore_references_and_cached_nodes_in_one_transaction(self):
        client = Client()
        client.wait()
        client.request("/api/backup", 401)
        client.request("/api/backup", 401, "POST", {})
        client.login()

        source = client.request("/api/documents/source", 201, "POST", {
            "name": "Backup source", "text": "trojan://fixture@backup.example.org:443#BackupNode",
        })["id"]
        ruleset = str(Store(os.environ["DATABASE_URL"]).save("ruleset", RuleSet(
            name="Backup rule set", url="https://example.org/rules.yaml", refresh_minutes=0,
            import_format="mihomo",
        ), loader=lambda _: ["DOMAIN,example.org"]))
        profile = client.request("/api/documents/profile", 201, "POST", {
            "name": "Backup profile", "fallback": "Auto",
            "groups": [{"name": "Auto", "sources": [source]}],
            "routes": [{"ruleset": ruleset, "policy": "Auto"}],
        })["id"]
        client.request(f"/api/documents/{profile}/share/rotate", 200, "PUT")
        backup = client.request("/api/backup")
        backup["documents"] = [row for row in backup["documents"] if row["id"] in {source, ruleset, profile}]
        self.assertEqual(len(backup["documents"]), 3)
        self.assertTrue(all("share" not in row for row in backup["documents"]))

        for document_id in (profile, ruleset, source):
            client.request(f"/api/documents/{document_id}?revision=1", 204, "DELETE")

        for dependency in (source, ruleset):
            invalid = {**backup, "documents": [row for row in backup["documents"] if row["id"] != dependency]}
            client.request("/api/backup", 422, "POST", invalid)
        self.assertFalse({profile, ruleset, source} & {row["id"] for row in client.request("/api/documents")})
        self.assertEqual(client.request("/api/backup", 200, "POST", backup), {"restored": 3, "skipped": 0})
        self.assertEqual(client.request("/api/backup", 200, "POST", backup), {"restored": 0, "skipped": 3})

        rows = {row["id"]: row for row in client.request("/api/documents")}
        self.assertIsNone(rows[profile]["share"])
        self.assertEqual(rows[source]["node_count"], 1)
        self.assertEqual(rows[ruleset]["rule_count"], 1)
        self.assertEqual(rows[profile]["spec"]["routes"][0]["ruleset"], ruleset)
        self.assertEqual(rows[profile]["spec"]["groups"][0]["sources"], [source])
        preview = yaml.safe_load(client.request(f"/api/documents/{profile}/preview/mihomo")["text"])
        self.assertEqual(preview["proxies"][0]["name"], "BackupNode")
        self.assertIn("DOMAIN,example.org,Auto", preview["rules"])

        conflict = copy.deepcopy(backup)
        next(row for row in conflict["documents"] if row["id"] == ruleset)["spec"]["name"] = "Different"
        extra = copy.deepcopy(next(row for row in backup["documents"] if row["id"] == source))
        extra["id"] = str(uuid4())
        conflict["documents"].insert(0, extra)
        client.request("/api/backup", 422, "POST", conflict)
        self.assertNotIn(extra["id"], {row["id"] for row in client.request("/api/documents")})
