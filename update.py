#!/usr/bin/env python3
"""Build a public IPv4-only pfSense URL Table; no third-party packages."""
import argparse
import concurrent.futures
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent
SOURCES = ("system", "google", "cloudflare")
DOH = {"google": "https://dns.google/resolve",
       "cloudflare": "https://cloudflare-dns.com/dns-query"}
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def public_ip(value):
    if not isinstance(value, str):
        return None
    try:
        addr = ipaddress.IPv4Address(value)
        if addr.is_global and not (addr.is_multicast or addr.is_reserved or
                                  addr.is_loopback or addr.is_link_local):
            return str(addr)
    except (ValueError, TypeError):
        pass
    return None


def resolve_one(name, source):
    if source == "system":
        return {r[4][0] for r in socket.getaddrinfo(name + ".", None, socket.AF_INET,
                                                    socket.SOCK_STREAM)}
    url = DOH[source] + "?" + urllib.parse.urlencode({"name": name, "type": "A"})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json",
                                               "User-Agent": "VPN-AI-updater/1.0"})
    with urllib.request.urlopen(req, timeout=7) as response:
        payload = response.read(262145)
    if len(payload) > 262144:
        raise ValueError("DNS response too large")
    obj = json.loads(payload)
    if obj.get("Status") != 0:
        raise ValueError("DNS status " + str(obj.get("Status")))
    # Recursive resolvers follow CNAME chains; only accept A records for the
    # queried name or names on that chain, never unrelated additional records.
    answers = obj.get("Answer", [])
    allowed = {name.lower().rstrip(".")}
    for _ in range(32):
        expanded = allowed | {r["data"].lower().rstrip(".") for r in answers
                              if r.get("type") == 5 and
                              r.get("name", "").lower().rstrip(".") in allowed}
        if expanded == allowed:
            break
        allowed = expanded
    return {r["data"] for r in answers if r.get("type") == 1 and
            r.get("name", "").lower().rstrip(".") in allowed}


def load_config(path):
    cfg = json.loads(path.read_text(encoding="utf-8"))
    groups = cfg["groups"]
    if not isinstance(groups, dict) or not groups:
        raise ValueError("groups must be nonempty")
    for key, names in list(groups.items()) + [("optional", cfg.get("optional_domains", []))]:
        if not isinstance(names, list) or (key != "optional" and not names):
            raise ValueError(f"Invalid group {key}")
        for name in names:
            if not isinstance(name, str) or not HOST.fullmatch(name):
                raise ValueError(f"Use lowercase concrete FQDN, no wildcards: {name!r}")
            try:
                ipaddress.ip_address(name)
            except ValueError:
                continue
            raise ValueError(f"Not a hostname: {name}")
    for key in ("min_live_fraction", "min_previous_fraction"):
        if not 0 < cfg[key] <= 1:
            raise ValueError(f"Invalid {key}")
    if not 0 <= cfg["retention_hours"] <= 168 or not 1 <= cfg["max_entries"] <= 20000:
        raise ValueError("Limits out of range")
    return cfg


def collect(names, sources, resolver=resolve_one):
    live = {n: set() for n in names}
    errors = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(resolver, name, source): (name, source)
                   for name in names for source in sources}
        for fut in concurrent.futures.as_completed(futures):
            name, source = futures[fut]
            try:
                ips = {ip for x in fut.result() if (ip := public_ip(x))}
                live[name].update(ips)
                if not ips:
                    errors[f"{name}/{source}"] = "No public IPv4 A records"
            except Exception as exc:
                errors[f"{name}/{source}"] = f"{type(exc).__name__}: {exc}"[:180]
    return live, errors


def read_previous(folder, now):
    state_path, output_path = folder / "state.json", folder / "vpn_ai.txt"
    if not state_path.exists() and not output_path.exists():
        return {}, set()
    if not state_path.exists() or not output_path.exists():
        raise ValueError("Previous state/output missing; restore both from last good commit")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    if state.get("version") != 1 or not isinstance(state.get("records"), dict):
        raise ValueError("Invalid previous state")
    records = state["records"]
    for domain, ips in records.items():
        if not HOST.fullmatch(domain) or not isinstance(ips, dict):
            raise ValueError("Invalid cached domain")
        for ip, seen in ips.items():
            if public_ip(ip) != ip or not isinstance(seen, int) or not 0 < seen <= now + 600:
                raise ValueError("Invalid cached address/time")
    old = set()
    for line in output_path.read_text(encoding="ascii").splitlines():
        if not line.endswith("/32") or public_ip(line[:-3]) != line[:-3]:
            raise ValueError("Invalid prior output")
        old.add(line[:-3])
    if not old or old != {ip for ips in records.values() for ip in ips}:
        raise ValueError("Previous state and output disagree")
    return records, old


def build(cfg, live, previous, old, now):
    groups = cfg["groups"]
    required = {n for names in groups.values() for n in names}
    domains = required | set(cfg.get("optional_domains", []))
    # Filter a second time at the publication boundary.
    live = {n: {ip for x in live.get(n, ()) if (ip := public_ip(x))} for n in domains}
    hits = {g: sum(bool(live[n]) for n in set(names)) for g, names in groups.items()}
    missing = [g for g, count in hits.items() if not count]
    if missing:
        raise ValueError("No current IPv4 answers for groups: " + ", ".join(missing))
    count = sum(bool(live[n]) for n in required)
    if count < math.ceil(len(required) * cfg["min_live_fraction"]):
        raise ValueError(f"Too few live domains: {count}/{len(required)}")
    records = {}
    limit = now - int(cfg["retention_hours"] * 3600)
    for n in sorted(domains):
        ips = {ip: seen for ip, seen in previous.get(n, {}).items()
               if seen >= limit and public_ip(ip) == ip}
        ips.update({ip: now for ip in live[n]})
        if ips:
            records[n] = ips
    output = {ip for ips in records.values() for ip in ips}
    if not output or len(output) > cfg["max_entries"]:
        raise ValueError(f"Unsafe output size: {len(output)}")
    if old and len(output) < math.ceil(len(old) * cfg["min_previous_fraction"]):
        raise ValueError(f"Output shrank too much: {len(old)} -> {len(output)}")
    return records, output, hits


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                     dir=path.parent, delete=False) as tmp:
        name = tmp.name
        try:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            os.unlink(name)
            raise
    try:
        os.chmod(name, 0o644)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def run(folder, sources, resolver=resolve_one, now=None):
    now = int(time.time()) if now is None else now
    cfg = load_config(folder / "domains.json")
    previous, old = read_previous(folder, now)
    domains = {n for names in cfg["groups"].values() for n in names} | set(cfg.get("optional_domains", []))
    live, errors = collect(sorted(domains), sources, resolver)
    for name in sorted(domains):
        print(f"{name}: {len(live[name])} public IPv4")
    for key, message in sorted(errors.items()):
        print(f"DNS warning {key}: {message}")
    records, output, hits = build(cfg, live, previous, old, now)
    state = {"version": 1, "records": records}
    report = {"updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
              "sources": list(sources), "groups_live_domains": hits,
              "domain_count": len(domains), "live_domains": sum(bool(v) for v in live.values()),
              "entries": len(output), "added": len(output-old), "removed": len(old-output),
              "dns_warnings": errors}
    data = "".join(f"{ip}/32\n" for ip in sorted(output, key=ipaddress.IPv4Address))
    atomic_write(folder / "state.json", json.dumps(state, sort_keys=True, indent=2) + "\n")
    atomic_write(folder / "vpn_ai.txt", data)
    atomic_write(folder / "status.json", json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(f"Generated {len(output)} entries: +{len(output-old)}, -{len(old-output)}")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, default=ROOT)
    parser.add_argument("--sources", nargs="+", choices=SOURCES, default=list(SOURCES))
    args = parser.parse_args()
    try:
        run(args.folder, tuple(dict.fromkeys(args.sources)))
    except Exception as exc:
        parser.exit(1, f"UPDATE REFUSED: {exc}\n")
