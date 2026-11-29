#!/usr/bin/env python3
"""
inspect_pcap.py - decode the synthetic captures without Wireshark or Suricata.

Checks every IPv4 and TCP checksum, reassembles each TCP direction, and prints the
SMB2 and RDP operations it finds. Use it to explain what each capture contains.

  python3 tools/inspect_pcap.py evidence/pcaps/known_bad.pcap
"""
import datetime
import struct
import sys
from collections import OrderedDict

CMDS = {0: "NEGOTIATE", 1: "SESSION_SETUP", 3: "TREE_CONNECT", 5: "CREATE", 6: "CLOSE", 9: "WRITE"}


def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def read(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        magic = struct.unpack("<I", hdr[:4])[0]
        assert magic == 0xA1B2C3D4, "not a little-endian microsecond pcap"
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, usec, incl, orig = struct.unpack("<IIII", rec)
            yield sec + usec / 1e6, f.read(incl)


def main(path):
    flows = OrderedDict()
    bad_sum = 0
    n = 0
    for ts, frame in read(path):
        n += 1
        ip = frame[14:]
        ihl = (ip[0] & 0xF) * 4
        if csum(ip[:ihl]) != 0:
            bad_sum += 1
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        tcp = ip[ihl:struct.unpack("!H", ip[2:4])[0]]
        pseudo = ip[12:20] + struct.pack("!BBH", 0, 6, len(tcp))
        if csum(pseudo + tcp) != 0:
            bad_sum += 1
        sport, dport = struct.unpack("!HH", tcp[:4])
        payload = tcp[(tcp[12] >> 4) * 4:]
        if payload:
            key = (src, sport, dst, dport)
            flows.setdefault(key, [ts, b""])
            flows[key][1] += payload

    print("%s: %d packets, %d bad checksums" % (path, n, bad_sum))
    for (src, sport, dst, dport), (ts, data) in flows.items():
        if dport not in (445, 3389):
            continue  # print the client side only; responses are summarised by status
        when = datetime.datetime.fromtimestamp(ts, datetime.UTC).strftime("%Y-%m-%d %H:%M:%S")
        if dport == 3389:
            cookie = data.split(b"mstshash=")[1].split(b"\r\n")[0].decode() if b"mstshash=" in data else "-"
            print("  %s  RDP  %s -> %s  X.224 connect request, user cookie=%s" % (when, src, dst, cookie))
            continue
        ops, off = [], 0
        while off + 4 <= len(data):
            ln = struct.unpack("!I", b"\x00" + data[off + 1:off + 4])[0]
            msg = data[off + 4:off + 4 + ln]
            off += 4 + ln
            assert msg[:4] == b"\xfeSMB", "bad SMB2 magic"
            cmd = struct.unpack("<H", msg[12:14])[0]
            body = msg[64:]
            if cmd == 3:
                po, pl = struct.unpack("<HH", body[4:8])
                ops.append("TREE_CONNECT " + msg[po:po + pl].decode("utf-16-le"))
            elif cmd == 5:
                no, nl = struct.unpack("<HH", body[44:48])
                ops.append("CREATE " + msg[no:no + nl].decode("utf-16-le"))
            elif cmd == 9:
                ops.append("WRITE %dB" % struct.unpack("<I", body[4:8])[0])
        # collapse consecutive writes
        out = []
        for o in ops:
            if o.startswith("WRITE") and out and out[-1].startswith("WRITE"):
                out[-1] = "WRITE x2+"
            else:
                out.append(o)
        print("  %s  SMB  %s -> %s  %s" % (when, src, dst, " | ".join(out)))
    return bad_sum


if __name__ == "__main__":
    rc = 0
    for p in sys.argv[1:]:
        rc |= main(p) != 0
    sys.exit(rc)
