#!/usr/bin/env python3
"""Precompute dashboard sample data from a classic pcap (stdlib only).

Usage: python3 tools/analyze_pcap.py test_dpi.pcap > sample-data.json
Mirrors the in-browser parser in app.js: Ethernet/raw-IP/Linux-cooked,
IPv4/IPv6, TCP/UDP/ICMP, DNS qnames, HTTP Host, TLS SNI (best effort).
"""
import json
import struct
import sys
from collections import Counter, defaultdict


def dns_name(b, o, end):
    labels, guard = [], 0
    while o < end and guard < 40:
        guard += 1
        ln = b[o]
        if ln == 0:
            break
        if ln & 0xC0 == 0xC0:
            if o + 1 >= end:
                break
            o = ((ln & 0x3F) << 8) | b[o + 1]
            continue
        if o + 1 + ln > end:
            break
        labels.append(b[o + 1:o + 1 + ln].decode("ascii", "replace"))
        o += 1 + ln
    return ".".join(labels)


def tls_sni(b, o, end):
    try:
        if end - o < 5 or b[o] != 0x16:
            return None
        p = o + 5
        if p >= end or b[p] != 0x01:
            return None
        p += 4 + 2 + 32
        p += 1 + b[p]                                  # session id
        p += 2 + struct.unpack(">H", b[p:p + 2])[0]    # cipher suites
        p += 1 + b[p]                                  # compression
        ext_end = min(end, p + 2 + struct.unpack(">H", b[p:p + 2])[0])
        p += 2
        while p + 4 <= ext_end:
            typ, ln = struct.unpack(">HH", b[p:p + 4])
            if typ == 0 and p + 4 + ln <= end:
                q = p + 6
                if q + 3 <= end and b[q] == 0:
                    nlen = struct.unpack(">H", b[q + 1:q + 3])[0]
                    return b[q + 3:q + 3 + nlen].decode("ascii", "replace")
            p += 4 + ln
    except (IndexError, struct.error):
        pass
    return None


def http_host(b, o, end):
    txt = b[o:min(end, o + 2048)].decode("latin1")
    if not txt.split(" ", 1)[0] in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
        return None
    for line in txt.split("\r\n"):
        if line.lower().startswith("host:"):
            return line[5:].strip()
    return ""


def analyze(path):
    data = open(path, "rb").read()
    magic = data[:4]
    if magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    else:
        raise SystemExit("Not a classic pcap file (bad magic).")
    linktype = struct.unpack(endian + "I", data[20:24])[0]

    packets, off = [], 24
    while off + 16 <= len(data):
        sec, frac, caplen, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        packets.append((sec + frac / (1e9 if nano else 1e6), data[off:off + caplen]))
        off += caplen

    protocols, apps, talkers, domains = Counter(), Counter(), Counter(), Counter()
    flows, timeline = {}, defaultdict(lambda: {"packets": 0, "bytes": 0})
    total_bytes = 0
    t0 = packets[0][0] if packets else 0

    for ts, d in packets:
        total_bytes += len(d)
        bucket = int(ts - t0)
        timeline[bucket]["packets"] += 1
        timeline[bucket]["bytes"] += len(d)
        o, ethertype = 0, None
        if linktype == 1:
            if len(d) < 14:
                continue
            ethertype = struct.unpack(">H", d[12:14])[0]
            o = 14
            if ethertype in (0x8100, 0x88A8):
                ethertype = struct.unpack(">H", d[16:18])[0]
                o = 18
        elif linktype == 113:
            ethertype = struct.unpack(">H", d[14:16])[0]
            o = 16
        else:
            ethertype = 0x86DD if d[0] >> 4 == 6 else 0x0800

        if ethertype == 0x0800 and len(d) >= o + 20:
            ihl = (d[o] & 0x0F) * 4
            proto_num = d[o + 9]
            src = ".".join(str(x) for x in d[o + 12:o + 16])
            dst = ".".join(str(x) for x in d[o + 16:o + 20])
            ip_end = min(len(d), o + (struct.unpack(">H", d[o + 2:o + 4])[0] or len(d)))
            payload = o + ihl
        elif ethertype == 0x86DD and len(d) >= o + 40:
            proto_num = d[o + 6]
            src = ":".join("%x" % struct.unpack(">H", d[o + 8 + i:o + 10 + i])[0] for i in range(0, 16, 2))
            dst = ":".join("%x" % struct.unpack(">H", d[o + 24 + i:o + 26 + i])[0] for i in range(0, 16, 2))
            ip_end, payload = len(d), o + 40
        else:
            protocols["Non-IP"] += 1
            apps["Other"] += 1
            continue

        proto = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMP"}.get(proto_num, "IP-%d" % proto_num)
        protocols[proto] += 1
        talkers[src] += len(d)
        talkers[dst] += len(d)
        sport = dport = 0
        app_off = -1
        if proto == "TCP" and payload + 20 <= ip_end:
            sport, dport = struct.unpack(">HH", d[payload:payload + 4])
            app_off = payload + (d[payload + 12] >> 4) * 4
        elif proto == "UDP" and payload + 8 <= ip_end:
            sport, dport = struct.unpack(">HH", d[payload:payload + 4])
            app_off = payload + 8

        app, domain = ("ICMP" if proto == "ICMP" else "Other"), ""
        if 0 <= app_off < ip_end:
            if 53 in (sport, dport):
                app, domain = "DNS", dns_name(d, app_off + 12, ip_end)
            elif 443 in (sport, dport):
                app, domain = "TLS", tls_sni(d, app_off, ip_end) or ""
            elif 80 in (sport, dport):
                app, domain = "HTTP", http_host(d, app_off, ip_end) or ""
            else:
                sni = tls_sni(d, app_off, ip_end)
                if sni:
                    app, domain = "TLS", sni
        elif 443 in (sport, dport):
            app = "TLS"
        elif 80 in (sport, dport):
            app = "HTTP"
        elif 53 in (sport, dport):
            app = "DNS"
        apps[app] += 1
        if domain:
            domains[domain] += 1

        a, c = "%s:%d" % (src, sport), "%s:%d" % (dst, dport)
        key = proto + "|" + "|".join(sorted([a, c]))
        f = flows.setdefault(key, {"protocol": proto, "app": app, "domain": "",
                                   "src": src, "sport": sport, "dst": dst, "dport": dport,
                                   "packets": 0, "bytes": 0,
                                   "first": ts - t0, "last": ts - t0})
        f["packets"] += 1
        f["bytes"] += len(d)
        f["last"] = ts - t0
        if domain and not f["domain"]:
            f["domain"] = domain
        if app != "Other" and f["app"] == "Other":
            f["app"] = app

    return {
        "source": "Bundled sample: test_dpi.pcap (generated by generate_test_pcap.py)",
        "totalPackets": len(packets),
        "totalBytes": total_bytes,
        "durationSec": round(packets[-1][0] - t0, 3) if packets else 0,
        "protocols": dict(protocols),
        "apps": dict(apps),
        "timeline": [{"t": t, **timeline[t]} for t in sorted(timeline)],
        "flows": sorted(flows.values(), key=lambda f: -f["bytes"]),
        "topTalkers": [{"ip": ip, "bytes": n} for ip, n in talkers.most_common(10)],
        "domains": [{"domain": d, "count": n} for d, n in domains.most_common()],
    }


if __name__ == "__main__":
    print(json.dumps(analyze(sys.argv[1] if len(sys.argv) > 1 else "test_dpi.pcap"), indent=1))
