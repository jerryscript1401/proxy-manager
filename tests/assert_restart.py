from support import Client

client = Client()
client.wait()
client.login()
rows = client.request("/api/documents")
row = next(doc for doc in rows if doc["spec"]["name"] == "Persisted dual profile")
rendered = client.request(f"/api/documents/{row['id']}/preview/mihomo")
assert rendered["nodes"] == 3, rendered["nodes"]
assert "MATCH,Japan" in rendered["text"]
print("Configuration, references and cached nodes survived restart.")
