"""Read the ECHConfigList that a client would obtain from HTTPS DNS records."""

import base64
import binascii
import ipaddress
import re
import time
from functools import lru_cache

import dns.exception
import dns.name
import dns.resolver
from dns.rdtypes.svcbbase import ParamKey


class ECHError(ValueError):
    """Carries a fixed diagnostic key."""


def encode_ech_config(data):
    # ECHConfigList has a two-byte length followed by version/length entries.
    if len(data) < 6 or int.from_bytes(data[:2], "big") != len(data) - 2:
        raise ECHError("ech_config")
    offset = 2
    while offset < len(data):
        if offset + 4 > len(data):
            raise ECHError("ech_config")
        size = int.from_bytes(data[offset + 2:offset + 4], "big")
        offset += 4 + size
    if offset != len(data):
        raise ECHError("ech_config")
    return base64.b64encode(data).decode("ascii")


def inline_ech_config(value):
    if not isinstance(value, str):
        raise ECHError("ech_config")
    value = value.strip()
    if not value or len(value) > 87384:
        raise ECHError("ech_config")
    try:
        data = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise ECHError("ech_config") from None
    return encode_ech_config(data)


def query_name(value):
    if not isinstance(value, str):
        raise ECHError("ech_name")
    value = value.strip()
    try:
        ipaddress.ip_address(value.rstrip(".").strip("[]"))
    except ValueError:
        pass
    else:
        raise ECHError("ech_name")
    try:
        name = dns.name.from_text(value).canonicalize()
    except (dns.exception.DNSException, ValueError):
        raise ECHError("ech_name") from None
    if len(name.labels) < 3 or any(not re.fullmatch(rb"[a-z0-9_-]{1,63}", label) for label in name.labels[:-1]):
        raise ECHError("ech_name")
    return name


@lru_cache(maxsize=1)
def system_resolver():
    resolver = dns.resolver.Resolver()
    resolver.cache = dns.resolver.LRUCache(max_size=512)
    resolver.timeout = 1.0
    return resolver


def resolve_https(name, lifetime):
    return system_resolver().resolve(name, "HTTPS", search=False, lifetime=lifetime, raise_on_no_answer=False)


class ECHLookup:
    """Share an HTTPS lookup per name and bound the DNS work of each export."""

    def __init__(self, resolve=resolve_https, budget=5.0):
        self.resolve = resolve
        self.cache = {}
        self.deadline = None
        self.budget = budget

    def __call__(self, hostname):
        name = query_name(hostname)
        if self.deadline is None:
            self.deadline = time.monotonic() + self.budget
        followed = set()
        current = name
        while current not in followed and len(followed) < 5:
            followed.add(current)
            if current not in self.cache:
                self.cache[current] = self.lookup(current)
            result, error = self.cache[current]
            if error:
                raise ECHError(error)
            if isinstance(result, str):
                return result
            current = result
        raise ECHError("ech_dns_alias")

    def lookup(self, name):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            return None, "ech_dns"
        try:
            records = sorted(self.resolve(name, min(remaining, 2.0)), key=lambda row: row.priority)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None, "ech_dns_missing"
        except (dns.exception.DNSException, OSError):
            return None, "ech_dns"
        alias = next((record for record in records if record.priority == 0), None)
        if alias is not None:
            return (None, "ech_dns_missing") if alias.target == dns.name.root else (alias.target.canonicalize(), None)
        for record in records:
            parameter = record.params.get(ParamKey.ECH)
            if parameter is not None:
                try:
                    return encode_ech_config(parameter.ech), None
                except ECHError as exc:
                    return None, exc.args[0]
        return None, "ech_dns_missing"
