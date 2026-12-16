import json
import os
import time
from http.cookiejar import CookieJar
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, Request, build_opener


class Client:
    def __init__(self):
        self.base = os.getenv("PM_TEST_URL", "http://127.0.0.1:8080")
        self.opener = build_opener(HTTPCookieProcessor(CookieJar()))

    def request(self, path, status=200, method="GET", data=None, marker=True):
        headers = {"Content-Type": "application/json"}
        if marker:
            headers["X-Proxy-Manager"] = "1"
        body = json.dumps(data).encode() if data is not None else None
        request = Request(self.base + path, method=method, headers=headers, data=body)
        try:
            response = self.opener.open(request, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            content = response.read().decode()
            if response.status != status:
                raise AssertionError(f"{method} {path.split('?')[0]} returned {response.status}, wanted {status}: {content[:250]}")
            if response.status == 204:
                return content
            return json.loads(content) if "application/json" in response.headers.get("Content-Type", "") else content

    def wait(self):
        for _ in range(40):
            try:
                if self.request("/health") == {"status": "ok"}:
                    return
            except (AssertionError, URLError):
                time.sleep(0.5)
        raise AssertionError("Application failed to become healthy")

    def login(self):
        self.request("/api/login", 204, "POST", {
            "username": "admin", "password": os.environ["ADMIN_PASSWORD"],
        })
