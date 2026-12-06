"""Find ordered overlaps among inline rules whose predicates can be compared."""

from ipaddress import ip_network

MAX_CONFLICTS_SHOWN = 100
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX"}
IP_TYPES = {"IP-CIDR", "IP-CIDR6", "SRC-IP", "SRC-IP-CIDR"}
SIMPLE_TYPES = DOMAIN_TYPES | IP_TYPES | {
    "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD", "DST-PORT", "DEST-PORT", "SRC-PORT",
    "GEOIP", "IP-ASN", "GEOSITE", "NETWORK", "PROCESS-NAME",
}


def predicate(line):
    kind, separator, value = line.strip().partition(",")
    if not separator or kind not in SIMPLE_TYPES:
        return None
    no_resolve = value.endswith(",no-resolve")
    if no_resolve:
        value = value.removesuffix(",no-resolve")
    operand, separator, policy = value.rpartition(",")
    if not separator or not policy.strip() or not operand.strip() or "," in operand:
        return None
    return kind, operand.strip(), policy.strip(), no_resolve


def comparable_keys(kind, operand, no_resolve):
    if kind in DOMAIN_TYPES:
        domain = operand.rstrip(".").lower()
        labels = domain.split(".")
        if kind == "DOMAIN":
            yield kind, domain, no_resolve
        for index in range(len(labels)):
            yield "DOMAIN-SUFFIX", ".".join(labels[index:]), no_resolve
    elif kind in IP_TYPES:
        try:
            network = ip_network(operand, strict=False)
        except ValueError:
            yield kind, operand, no_resolve
            return
        category = "source-ip" if kind in {"SRC-IP", "SRC-IP-CIDR"} else "destination-ip"
        address = int(network.network_address)
        for prefix in range(network.prefixlen, -1, -1):
            yield category, network.version, prefix, address >> (network.max_prefixlen - prefix), no_resolve
    else:
        if kind in {"DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "GEOIP"}:
            operand = operand.lower()
        yield kind, operand, no_resolve


def find_rule_conflicts(lines, origins):
    parsed = [predicate(line) for line in lines]
    compared_keys = {next(comparable_keys(kind, operand, no_resolve))
                     for kind, operand, _, no_resolve in filter(None, parsed)}
    exact, narrower = {}, {}
    conflicts, total = [], 0
    for index, parts in enumerate(parsed, 1):
        if not parts:
            continue
        kind, operand, policy, no_resolve = parts
        key, *broader = comparable_keys(kind, operand, no_resolve)
        broader = [parent for parent in broader if parent in compared_keys]
        row = {"position": index, "rule": lines[index - 1], "policy": policy,
               "source": origins[index - 1] if index <= len(origins) else None}
        earlier = min((exact[match] for match in [key, *broader] if match in exact),
                      key=lambda item: item["position"], default=None)
        relation = "duplicate" if earlier and earlier["policy"] == policy else "shadowed"
        if earlier is None:
            earlier = next((item for item in narrower.get(key, ()) if item["policy"] != policy), None)
            relation = "partial"
        if earlier is not None:
            total += 1
            if len(conflicts) < MAX_CONFLICTS_SHOWN:
                conflicts.append({"relation": relation, "earlier": earlier, "later": row})
        exact.setdefault(key, row)
        for parent in broader:
            first = narrower.setdefault(parent, [])
            # Keep the earliest witness and an alternative policy for partial overlaps.
            if not first or (len(first) == 1 and first[0]["policy"] != row["policy"]):
                first.append(row)
    return {"count": total, "entries": conflicts}
