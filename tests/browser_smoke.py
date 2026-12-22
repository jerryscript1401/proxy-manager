"""Exercise the diagnostic downloads through the built image in Chromium."""

import os

from playwright.sync_api import expect, sync_playwright

from support import Client


def check_downloads(client):
    manual_id = client.request("/api/documents/ruleset", 201, "POST", {
        "name": "Browser inline rules",
        "rules": [{"match": "DOMAIN,inline.example"}],
    })["id"]
    references = {
        "surge": "https://rules.example.invalid/surge.list",
        "mihomo": "https://rules.example.invalid/mihomo.yaml",
    }
    reference_id = client.request("/api/documents/ruleset", 201, "POST", {
        "name": "Browser URL rules",
        "reference": {"surge_url": references["surge"], "mihomo_url": references["mihomo"]},
    })["id"]
    name = "Browser diagnostics smoke test"
    client.request("/api/documents/profile", 201, "POST", {
        "name": name,
        "groups": [{"name": "Test policy"}],
        "routes": [{"ruleset": manual_id, "policy": "DIRECT"},
                   {"ruleset": reference_id, "policy": "Test policy"}],
    })

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(accept_downloads=True)
        page.add_init_script('localStorage.setItem("proxy-manager-language", "en")')
        page.goto(client.base)
        page.locator('#login-form input[name="password"]').fill(os.environ["ADMIN_PASSWORD"])
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.get_by_role("button", name="Profiles", exact=True).click()
        page.locator("article").filter(has_text=name).get_by_role("button", name="Preview and links").click()

        for label, extension in (("Surge", "surge.conf"), ("Mihomo", "mihomo.yaml")):
            target = label.lower()
            button = page.get_by_role("button", name=f"Download {label} diagnostics")
            dialog = page.get_by_role("dialog", name=f"Download {label} diagnostics")
            button.click()
            expect(dialog.get_by_role("checkbox", name="Browser inline rules")).to_be_checked()
            expect(dialog.get_by_role("checkbox", name="Browser URL rules")).to_be_checked()
            with page.expect_download() as event:
                dialog.get_by_role("button", name="Inline rules", exact=True).click()
            download = event.value
            assert download.suggested_filename == f"debug-{extension}", download.suggested_filename
            inline = download.path().read_text(encoding="utf-8")
            assert "DOMAIN,inline.example,DIRECT" in inline
            assert references[target] in inline

            expect(dialog).to_be_hidden()
            button.click()
            dialog.get_by_role("checkbox", name="Browser inline rules").uncheck()
            dialog.get_by_role("checkbox", name="Include rule set URLs").uncheck()
            dialog.get_by_role("checkbox", name="Include policy groups").uncheck()
            with page.expect_download() as event:
                dialog.get_by_role("button", name="URL references", exact=True).click()
            download = event.value
            assert download.suggested_filename == f"debug-reference-{extension}", download.suggested_filename
            reference = download.path().read_text(encoding="utf-8")
            assert "RULE-SET," in reference and "Test policy" in reference
            assert "inline.example" not in reference and references[target] not in reference
            assert "[Proxy Group]" not in reference and "proxy-groups:" not in reference
            print(f"{label}: verified inline and URL-reference attachments in Chromium.")

        browser.close()


if __name__ == "__main__":
    client = Client()
    client.wait()
    client.login()
    check_downloads(client)
