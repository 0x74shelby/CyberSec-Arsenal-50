#!/usr/bin/env python3
import argparse

import dns.resolver
import dns.reversename

DEFAULT_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]


DOH_URL = "https://dns.google/resolve"
USE_DOH = False


def query_doh(name, rtype):
    import requests
    r = requests.get(DOH_URL, params={"name": str(name), "type": rtype}, timeout=8).json()
    if r.get("Status") == 3: return ["NXDOMAIN (does not exist)"], None
    ans = [a for a in r.get("Answer", []) if a.get("type") == dns.rdatatype.from_text(rtype)]
    return [a["data"] for a in ans], (ans[0]["TTL"] if ans else None)


def query(resolver, name, rtype):
    global USE_DOH
    if USE_DOH: return query_doh(name, rtype)
    try:
        ans = resolver.resolve(name, rtype)
        return [f"{r.to_text()}" for r in ans], ans.rrset.ttl
    except dns.resolver.NoAnswer: return [], None
    except dns.resolver.NXDOMAIN: return ["NXDOMAIN (does not exist)"], None
    except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout):
        print("[i] classic DNS (UDP/TCP 53) unreachable - switching to DNS-over-HTTPS"); USE_DOH = True
        return query_doh(name, rtype)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="DNS lookup tool")
    ap.add_argument("name"); ap.add_argument("-t", "--types", nargs="+", default=DEFAULT_TYPES)
    ap.add_argument("--server", help="DNS server to use, e.g. 8.8.8.8"); ap.add_argument("--reverse", action="store_true")
    ap.add_argument("--doh", action="store_true", help="use DNS-over-HTTPS (encrypted DNS) instead of UDP/53")
    a = ap.parse_args()
    USE_DOH = a.doh
    res = dns.resolver.Resolver()
    if a.server: res.nameservers = [a.server]
    res.lifetime = 5
    print(f"Resolver: {DOH_URL + ' (DoH)' if USE_DOH else ', '.join(res.nameservers)}\n")
    if a.reverse:
        rev = dns.reversename.from_address(a.name)
        recs, _ = query(res, rev, "PTR"); print(f"PTR {rev}: {', '.join(recs) or '-'}")
    else:
        for t in a.types:
            recs, ttl = query(res, a.name, t)
            for r in recs: print(f"{t:<6} {('TTL ' + str(ttl)) if ttl else '':<9} {r}")
        spf = [r for r in query(res, a.name, "TXT")[0] if "v=spf1" in r]
        dmarc = [r for r in query(res, "_dmarc." + a.name, "TXT")[0] if "v=DMARC1" in r]
        print("\nEmail security:")
        print("  SPF  :", spf[0] if spf else "MISSING - domain can be spoofed more easily")
        print("  DMARC:", dmarc[0] if dmarc else "MISSING")
