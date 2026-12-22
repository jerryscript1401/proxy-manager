"""Exercise profile editing and diagnostic downloads through the built image in Chromium."""

import os

from playwright.sync_api import expect, sync_playwright

from support import Client


def check_upstream_selection(page, client):
    default_id = client.request("/api/documents/source", 201, "POST", {
        "name": "Browser default upstream", "text": "trojan://fixture@default.example.org:443#BrowserDefault",
    })["id"]
    client.request("/api/documents/source", 201, "POST", {
        "name": "Browser group upstream", "text": "trojan://fixture@override.example.org:443#BrowserOverride",
    })
    name = "Browser upstream defaults"
    client.request("/api/documents/profile", 201, "POST", {
        "name": name,
        "sources": [default_id],
        "groups": [{"name": "Browser inherited", "direct": False}, {"name": "Browser override", "direct": False}],
    })

    page.reload()
    page.get_by_role("button", name="Profiles", exact=True).click()
    card = page.locator("article").filter(has_text=name)
    card.get_by_role("button", name="Edit", exact=True).click()
    default_upstreams = page.get_by_role("group", name="Default upstream subscriptions")
    expect(default_upstreams.get_by_role("checkbox", name="Browser default upstream")).to_be_checked()
    expect(default_upstreams.get_by_role("checkbox", name="Browser group upstream")).not_to_be_checked()
    group_upstreams = page.get_by_role("group", name="Group upstreams (leave empty to use profile defaults)")
    expect(group_upstreams).to_have_count(2)
    group_upstreams.nth(1).get_by_role("checkbox", name="Browser group upstream").check()
    page.get_by_role("combobox", name="Selection mode", exact=True).first.select_option(label="Relay jump group")
    page.get_by_role("combobox", name="Route through relay group").select_option(label="Browser inherited")
    page.get_by_role("button", name="Save", exact=True).click()
    card.get_by_role("button", name="Preview and links").click()
    page.get_by_role("button", name="Surge", exact=True).click()
    preview = page.locator("pre")
    expect(preview).to_contain_text("Browser inherited = select, BrowserDefault\n")
    expect(preview).to_contain_text("Browser override = select, BrowserOverride (via Browser inherited)\n")
    expect(preview).to_contain_text("underlying-proxy=Browser inherited")
    page.get_by_role("button", name="Mihomo", exact=True).click()
    expect(preview).to_contain_text("dialer-proxy: Browser inherited")
    print("Verified a group-specific upstream and its relay settings in Chromium.")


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

        check_upstream_selection(page, client)
        browser.close()


if __name__ == "__main__":
    client = Client()
    client.wait()
    client.login()
    check_downloads(client)
