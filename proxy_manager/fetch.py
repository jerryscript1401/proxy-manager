"""Bounded public HTTP downloads with DNS resolution pinned to the connection."""
import http.client
import ipaddress
import socket
import time
from urllib.parse import urljoin, urlsplit

MAX_BYTES = 4 * 1024 * 1024


def source_url(value):
    try:
        url = urlsplit(value)
        port = url.port
        if (url.scheme not in {"http", "https"} or not url.hostname
                or url.username is not None or url.password is not None
                or url.fragment or port == 0 or any(ord(c) < 33 for c in value)):
            raise ValueError
    except ValueError:
        raise ValueError("请输入有效的 HTTP(S) 订阅地址") from None
    return url


def connect_public(address, timeout, _source_address=None):
    host, port = address
    entries = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not entries:
        raise ValueError("订阅域名没有可用地址")
    for _, _, _, _, address in entries:
        ip = ipaddress.ip_address(address[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError("订阅地址必须指向公网")
        if ip.version == 6 and (ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96")):
            raise ValueError("订阅地址必须指向公网")
    deadline = time.monotonic() + timeout
    for family, socktype, proto, _, address in entries:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(remaining)
            sock.connect(address)
            return sock
        except OSError:
            sock.close()
    raise OSError("连接订阅服务器失败")


def download(value, user_agent):
    deadline = time.monotonic() + 25
    for _ in range(5):
        url = source_url(value)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("订阅下载超时")
        cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        conn = cls(url.hostname, url.port, timeout=min(8, remaining))
        conn._create_connection = connect_public
        try:
            path = (url.path or "/") + ("?" + url.query if url.query else "")
            conn.request("GET", path, headers={"User-Agent": user_agent, "Accept-Encoding": "identity"})
            response = conn.getresponse()
            if response.status in {301, 302, 303, 307, 308} and response.getheader("Location"):
                value = urljoin(value, response.getheader("Location"))
                continue
            if response.status != 200:
                raise ValueError(f"上游返回 HTTP {response.status}")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("上游返回了压缩内容")
            data = bytearray()
            while True:
                if time.monotonic() > deadline:
                    raise ValueError("订阅下载超时")
                chunk = response.read1(min(65536, MAX_BYTES + 1 - len(data)))
                if not chunk:
                    return data.decode("utf-8-sig")
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise ValueError("订阅大小超过 4 MiB")
        finally:
            conn.close()
    raise ValueError("上游重定向次数过多")
