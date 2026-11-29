#!/usr/bin/env python3
# Copyright 2026 hrzlgnm
# SPDX-License-Identifier: MIT
"""Redact a classic Ethernet pcap of mDNS traffic (UDP 5353).

Consistently replaces MAC and IP addresses, hostnames (`.local` and
unicast-style), instance names, subtype labels, reverse-mapping names
and TXT values (but a few harmless keys, `TXT_KEEP`); zeroes EDNS0
Owner MACs and the rdata of record types it doesn't model. Packets it
can't walk are dropped and counted. Keeps timestamps, record types,
TTLs, cache-flush/QU bits, ports and service types.

usage: redact_mdns.py IN.pcap OUT.pcap MAP.json
MAP.json (original -> replacement) is the key to the redaction: keep it
private, never next to the redacted capture.
"""
import ipaddress, json, struct, sys

TXT_KEEP = {"model", "txtvers", "srcvers", "vers", "protovers", "rpvr", "features", "flags"}


class Mapper:
    def __init__(self):
        self.v4, self.v6, self.mac, self.host, self.inst, self.txt, self.sub = {}, {}, {}, {}, {}, {}, {}

    def ip4(self, b):
        a = ipaddress.IPv4Address(b)
        if a.is_multicast or a.is_unspecified or int(a) == 0xFFFFFFFF:
            return b
        k = str(a)
        if k not in self.v4:
            n = len(self.v4) + 1
            self.v4[k] = str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("192.0.2.0")) + n))
        return ipaddress.IPv4Address(self.v4[k]).packed

    def ip6(self, b):
        a = ipaddress.IPv6Address(b)
        if a.is_multicast or a.is_unspecified:
            return b
        k = str(a)
        if k not in self.v6:
            n = len(self.v6) + 1
            base = "fe80::" if a.is_link_local else "2001:db8::"
            self.v6[k] = str(ipaddress.IPv6Address(int(ipaddress.IPv6Address(base)) + n))
        return ipaddress.IPv6Address(self.v6[k]).packed

    def mac_(self, b):
        if b[0] & 1:  # multicast/broadcast
            return b
        k = b.hex(":")
        if k not in self.mac:
            n = len(self.mac) + 1
            self.mac[k] = "02:00:00:00:%02x:%02x" % (n >> 8, n & 0xFF)
        return bytes.fromhex(self.mac[k].replace(":", ""))

    def _host(self, label):
        k = label.lower()
        if k not in self.host:
            self.host[k] = "host-%d" % (len(self.host) + 1)
        return self.host[k]

    def _inst(self, label):
        k = label.lower()
        if k not in self.inst:
            self.inst[k] = "Device %d" % (len(self.inst) + 1)
        return self.inst[k]

    def name(self, labels):
        """Map a list of label byte strings."""
        if not labels:
            return labels
        low = [l.decode("utf-8", "replace").lower() for l in labels]
        if low[-2:] == ["in-addr", "arpa"] and len(low) == 6:
            try:
                ip = bytes(int(x) for x in reversed(low[:4]))
                new = ipaddress.IPv4Address(self.ip4(ip))
                return [s.encode() for s in reversed(str(new).split("."))] + [b"in-addr", b"arpa"]
            except ValueError:
                pass
        if low[-2:] == ["ip6", "arpa"] and len(low) == 34:
            try:
                ip = bytes.fromhex("".join(reversed(low[:32])))
                new = ipaddress.IPv6Address(self.ip6(ip)).packed.hex()
                return [c.encode() for c in reversed(new)] + [b"ip6", b"arpa"]
            except ValueError:
                pass
        # Service names: <instance> . _type . _tcp|_udp . domain, or
        # <subtype> . _sub . _type . _tcp|_udp . domain
        for i in range(len(low) - 1):
            if low[i].startswith("_") and low[i + 1] in ("_tcp", "_udp"):
                if i == 0:
                    return labels  # a service type
                if low[i - 1] == "_sub":
                    return [self._sub(l) for l in labels[: i - 1]] + labels[i - 1 :]
                if low[0].startswith("_") and i == 1:
                    return labels  # e.g. _services._dns-sd._udp
                inst = b".".join(labels[:i]).decode("utf-8", "replace")
                return [self._inst(inst).encode()] + labels[i:]
        if low[-1] == "local" and len(low) >= 2:
            return [self._host(".".join(low[:-1])).encode(), b"local"]
        if len(low) >= 2 and not low[0].startswith("_"):
            # A unicast-style name (e.g. host.fritz.box): map all but the
            # last two labels, or all but the TLD for a two-label name.
            keep = 2 if len(low) >= 3 else 1
            return [self._host(".".join(low[:-keep])).encode()] + labels[-keep:]
        return labels

    def _sub(self, label):
        k = label.lower().decode("utf-8", "replace")
        if k not in self.sub:
            n = len(self.sub) + 1
            lead = b"_" if label.startswith(b"_") else b""
            body = b"sub%d" % n
            pad = max(len(label) - len(lead) - len(body), 0)
            self.sub[k] = (lead + body + b"x" * pad).decode()
        return self.sub[k].encode()

    def txt_string(self, s):
        text = s.decode("utf-8", "replace")
        key, sep, value = text.partition("=")
        if sep and key.lower() in TXT_KEEP:
            return s
        k = text.lower()
        if k not in self.txt:
            n = len(self.txt) + 1
            self.txt[k] = ("%s=r%d" % (key, n)) if sep and key else ("r%d" % n)
        return self.txt[k].encode()


def read_name(msg, off):
    labels, jumped, end, hops = [], False, off, 0
    while True:
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            jumped, off, hops = True, ptr, hops + 1
            if hops > 64:
                raise ValueError("pointer loop")
            continue
        labels.append(msg[off + 1 : off + 1 + n])
        off += 1 + n
    return labels, (end if jumped else off)


def write_name(labels):
    return b"".join(bytes([len(l)]) + l for l in labels) + b"\0"


def rewrite_rdata(m, rtype, msg, off, rdlen):
    rd = msg[off : off + rdlen]
    if rtype == 1 and rdlen == 4:
        return m.ip4(rd)
    if rtype == 28 and rdlen == 16:
        return m.ip6(rd)
    if rtype in (12, 5, 2):  # PTR, CNAME, NS
        labels, _ = read_name(msg, off)
        return write_name(m.name(labels))
    if rtype == 33:  # SRV
        labels, _ = read_name(msg, off + 6)
        return rd[:6] + write_name(m.name(labels))
    if rtype == 16:  # TXT
        out, i = b"", 0
        while i < rdlen:
            n = rd[i]
            s = m.txt_string(rd[i + 1 : i + 1 + n])
            out += bytes([len(s)]) + s
            i += 1 + n
        return out
    if rtype == 47:  # NSEC: next name, then bitmaps (never compressed in theory)
        labels, end = read_name(msg, off)
        return write_name(m.name(labels)) + msg[end : off + rdlen]
    if rtype == 13:  # HINFO: two character strings, kept
        return rd
    if rtype == 41:  # OPT: zero the Owner option's MACs (code 4)
        out, i = b"", 0
        while i + 4 <= rdlen:
            code, olen = struct.unpack("!HH", rd[i : i + 4])
            data = rd[i + 4 : i + 4 + olen]
            if code == 4:
                data = data[:2] + b"\0" * (len(data) - 2)
            out += struct.pack("!HH", code, len(data)) + data
            i += 4 + olen
        return out
    return b"\0" * rdlen  # opaque, out-of-scope rdata


def rewrite_dns(m, msg):
    qd, an, ns, ar = struct.unpack("!4H", msg[4:12])
    out, off = bytearray(msg[:12]), 12
    for _ in range(qd):
        labels, off = read_name(msg, off)
        out += write_name(m.name(labels)) + msg[off : off + 4]
        off += 4
    for _ in range(an + ns + ar):
        labels, off = read_name(msg, off)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", msg[off : off + 10])
        off += 10
        if off + rdlen > len(msg):
            raise ValueError("truncated rdata")
        rdata = rewrite_rdata(m, rtype, msg, off, rdlen)
        off += rdlen
        out += write_name(m.name(labels) if rtype != 41 else labels)
        out += struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata
    return bytes(out)


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def rewrite_frame(m, f):
    eth_dst, eth_src, etype = f[:6], f[6:12], struct.unpack("!H", f[12:14])[0]
    head = m.mac_(eth_dst) + m.mac_(eth_src) + f[12:14]
    p = f[14:]
    if etype == 0x0800:
        ihl = (p[0] & 0xF) * 4
        if p[9] != 17:
            return None
        src, dst = m.ip4(p[12:16]), m.ip4(p[16:20])
        udp = p[ihl:]
        sport, dport = struct.unpack("!HH", udp[:4])
        payload = rewrite_dns(m, udp[8:struct.unpack("!H", udp[4:6])[0]])
        ulen = 8 + len(payload)
        pseudo = src + dst + struct.pack("!BBH", 0, 17, ulen)
        uh = struct.pack("!HHHH", sport, dport, ulen, 0)
        uc = csum(pseudo + uh + payload) or 0xFFFF
        udp_new = struct.pack("!HHHH", sport, dport, ulen, uc) + payload
        iph = bytearray(p[:ihl])
        iph[2:4] = struct.pack("!H", ihl + len(udp_new))
        iph[10:12] = b"\0\0"
        iph[12:16], iph[16:20] = src, dst
        iph[10:12] = struct.pack("!H", csum(bytes(iph)))
        return head + bytes(iph) + udp_new
    if etype == 0x86DD:
        if p[6] != 17:
            return None
        src, dst = m.ip6(p[8:24]), m.ip6(p[24:40])
        udp = p[40:]
        sport, dport = struct.unpack("!HH", udp[:4])
        payload = rewrite_dns(m, udp[8:struct.unpack("!H", udp[4:6])[0]])
        ulen = 8 + len(payload)
        pseudo = src + dst + struct.pack("!IxxxB", ulen, 17)
        uh = struct.pack("!HHHH", sport, dport, ulen, 0)
        uc = csum(pseudo + uh + payload) or 0xFFFF
        udp_new = struct.pack("!HHHH", sport, dport, ulen, uc) + payload
        ip6 = bytearray(p[:40])
        ip6[4:6] = struct.pack("!H", len(udp_new))
        ip6[8:24], ip6[24:40] = src, dst
        return head + bytes(ip6) + udp_new
    return None


def main(src, dst, mapfile):
    data = open(src, "rb").read()
    magic = data[:4]
    le = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    e = "<" if le else ">"
    if struct.unpack(e + "I", data[20:24])[0] != 1:
        sys.exit("only Ethernet captures")
    m, out, off = Mapper(), bytearray(data[:24]), 24
    kept = dropped = 0
    while off + 16 <= len(data):
        ts, tf, incl, orig = struct.unpack(e + "IIII", data[off : off + 16])
        frame = data[off + 16 : off + 16 + incl]
        off += 16 + incl
        try:
            new = rewrite_frame(m, frame)
        except (ValueError, IndexError, struct.error):
            new = None
        if new is None:
            dropped += 1
            continue
        out += struct.pack(e + "IIII", ts, tf, len(new), len(new)) + new
        kept += 1
    open(dst, "wb").write(out)
    json.dump({k: getattr(m, k) for k in ("v4", "v6", "mac", "host", "inst", "txt", "sub")},
              open(mapfile, "w"), indent=1, ensure_ascii=False)
    print(f"kept {kept}, dropped {dropped}; hosts {len(m.host)}, instances {len(m.inst)}, "
          f"v4 {len(m.v4)}, v6 {len(m.v6)}, macs {len(m.mac)}, txt {len(m.txt)}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
