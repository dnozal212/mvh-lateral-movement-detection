#!/usr/bin/env python3
"""
make_pcaps.py - build synthetic SMB2 and RDP test captures for Meridian Valley Health.

Writes two files with no third-party libraries (no scapy needed):
  evidence/pcaps/known_bad.pcap   lateral movement that every rule must alert on
  evidence/pcaps/known_good.pcap  normal administration that no rule may alert on

All addresses, hostnames and accounts are fictional. Nothing here comes from a real network.

Address plan (matches config/address-groups.yaml):
  WORKSTATION_NET  10.20.0.0/16    billing and IT workstations
  SERVER_NET       10.30.0.0/16    file servers, domain controllers, admin hosts
  DC_SERVERS       10.30.0.10-11   DC01, DC02
  JUMP_HOST        10.30.10.5      hardened admin jump host
  BACKUP_SRV       10.30.0.50      nightly backup server
  DEPLOY_SRV       10.30.0.60      software deployment server
"""
import os
import struct
import sys
import time

# ---------------------------------------------------------------- pcap writing

def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip2b(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def mac_for(ip: str) -> bytes:
    return b"\x02\x00" + ip2b(ip)


class Pcap:
    def __init__(self, path):
        self.f = open(path, "wb")
        # global header: magic, v2.4, tz 0, sigfigs 0, snaplen 65535, linktype 1 (Ethernet)
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.ip_id = 1000

    def packet(self, ts, src, dst, sport, dport, seq, ack, flags, payload=b""):
        tcp_len = 20
        offset_flags = (5 << 12) | flags
        tcp_hdr = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags, 64240, 0, 0)
        pseudo = ip2b(src) + ip2b(dst) + struct.pack("!BBH", 0, 6, tcp_len + len(payload))
        csum = checksum(pseudo + tcp_hdr + payload)
        tcp_hdr = tcp_hdr[:16] + struct.pack("!H", csum) + tcp_hdr[18:]
        total = 20 + tcp_len + len(payload)
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, self.ip_id, 0x4000, 128, 6, 0,
                             ip2b(src), ip2b(dst))
        ip_hdr = ip_hdr[:10] + struct.pack("!H", checksum(ip_hdr)) + ip_hdr[12:]
        frame = mac_for(dst) + mac_for(src) + b"\x08\x00" + ip_hdr + tcp_hdr + payload
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        self.f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        self.f.write(frame)

    def close(self):
        self.f.close()


SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


class TcpSession:
    """A well-formed TCP conversation: handshake, request/response exchanges, FIN close."""

    _port = 49700

    def __init__(self, pcap, t, client, server, dport):
        TcpSession._port += 1
        self.p, self.t = pcap, t
        self.c, self.s = client, server
        self.cp, self.sp = TcpSession._port, dport
        self.cseq, self.sseq = 0x10000000 + TcpSession._port * 7, 0x20000000 + TcpSession._port * 11
        self._tick(0)
        self.p.packet(self.t, self.c, self.s, self.cp, self.sp, self.cseq, 0, SYN)
        self.cseq += 1
        self._tick()
        self.p.packet(self.t, self.s, self.c, self.sp, self.cp, self.sseq, self.cseq, SYN | ACK)
        self.sseq += 1
        self._tick()
        self.p.packet(self.t, self.c, self.s, self.cp, self.sp, self.cseq, self.sseq, ACK)

    def _tick(self, d=0.0004):
        self.t += d

    def to_server(self, data):
        self._tick(0.002)
        self.p.packet(self.t, self.c, self.s, self.cp, self.sp, self.cseq, self.sseq, PSH | ACK, data)
        self.cseq += len(data)
        self._tick()
        self.p.packet(self.t, self.s, self.c, self.sp, self.cp, self.sseq, self.cseq, ACK)

    def to_client(self, data):
        self._tick(0.002)
        self.p.packet(self.t, self.s, self.c, self.sp, self.cp, self.sseq, self.cseq, PSH | ACK, data)
        self.sseq += len(data)
        self._tick()
        self.p.packet(self.t, self.c, self.s, self.cp, self.sp, self.cseq, self.sseq, ACK)

    def close(self):
        self._tick(0.01)
        self.p.packet(self.t, self.c, self.s, self.cp, self.sp, self.cseq, self.sseq, FIN | ACK)
        self.cseq += 1
        self._tick()
        self.p.packet(self.t, self.s, self.c, self.sp, self.cp, self.sseq, self.cseq, FIN | ACK)
        self.sseq += 1
        self._tick()
        self.p.packet(self.t, self.c, self.s, self.cp, self.sp, self.cseq, self.sseq, ACK)
        return self.t


# ---------------------------------------------------------------- SMB2 messages

NEGOTIATE, SESSION_SETUP, TREE_CONNECT, CREATE, CLOSE, WRITE = 0x0000, 0x0001, 0x0003, 0x0005, 0x0006, 0x0009


def smb2_hdr(cmd, msg_id, response=False, tree_id=0, session_id=0, status=0):
    flags = 0x00000001 if response else 0
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, status, cmd, 1, flags, 0, msg_id,
                                     0xFEFF, tree_id, session_id) + b"\x00" * 16)


def utf16(s):
    return s.encode("utf-16-le")


class Smb2Client:
    """Drives one SMB2 session over a TcpSession, with server responses."""

    def __init__(self, sess: TcpSession, session_id):
        self.s = sess
        self.mid = 0
        self.sid = session_id
        self.next_tree = 1
        self.next_fid = 0x100

    def _rt(self, cmd, req_body, rsp_body, tree_id=0, rsp_tree=None):
        self.s.to_server(nbss_wrap(smb2_hdr(cmd, self.mid, False, tree_id, self.sid) + req_body))
        tid = tree_id if rsp_tree is None else rsp_tree
        self.s.to_client(nbss_wrap(smb2_hdr(cmd, self.mid, True, tid, self.sid) + rsp_body))
        self.mid += 1

    def negotiate(self):
        req = struct.pack("<HHHHI16sQ", 36, 2, 1, 0, 0x7F, b"MVH-CLIENT-GUID!", 0) + struct.pack("<HH", 0x0210, 0x0302)
        rsp = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x0302, 0, b"MVH-SERVER-GUID!", 0x2F,
                          8388608, 8388608, 8388608, 0, 0, 128, 0, 0)
        # negotiate is sent before a session exists
        saved, self.sid = self.sid, 0
        self._rt(NEGOTIATE, req, rsp)
        self.sid = saved

    def session_setup(self):
        req = struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 88, 0, 0)
        rsp = struct.pack("<HHHH", 9, 0, 72, 0)
        self._rt(SESSION_SETUP, req, rsp)

    def tree_connect(self, unc):
        path = utf16(unc)
        req = struct.pack("<HHHH", 9, 0, 72, len(path)) + path
        tid = self.next_tree
        self.next_tree += 1
        share_type = 0x02 if unc.upper().endswith("IPC$") else 0x01
        rsp = struct.pack("<HBBIII", 16, share_type, 0, 0, 0, 0x001F01FF)
        self._rt(TREE_CONNECT, req, rsp, tree_id=0, rsp_tree=tid)
        return tid

    def create(self, tree_id, name, write=True):
        nm = utf16(name)
        access = 0x0012019F if write else 0x0012019F
        req = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, access, 0x80, 0x07,
                          0x05 if write else 0x01, 0x40 if write else 0x0, 120, len(nm), 0, 0) + nm
        fid = struct.pack("<QQ", self.next_fid, self.next_fid + 0xABCDEF)
        self.next_fid += 1
        rsp = (struct.pack("<HBBI", 89, 0, 0, 2) + struct.pack("<QQQQQQ", 0, 0, 0, 0, 0, 0)
               + struct.pack("<II", 0x80, 0) + fid + struct.pack("<II", 0, 0))
        self._rt(CREATE, req, rsp, tree_id=tree_id)
        return fid

    def write(self, tree_id, fid, data, offset=0):
        req = struct.pack("<HHIQ", 49, 112, len(data), offset) + fid + struct.pack("<IIHHI", 0, 0, 0, 0, 0) + data
        rsp = struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0)
        self._rt(WRITE, req, rsp, tree_id=tree_id)

    def close_file(self, tree_id, fid):
        req = struct.pack("<HHI", 24, 0, 0) + fid
        rsp = struct.pack("<HHI", 60, 0, 0) + b"\x00" * 52
        self._rt(CLOSE, req, rsp, tree_id=tree_id)


def nbss_wrap(msg: bytes) -> bytes:
    return b"\x00" + struct.pack("!I", len(msg))[1:] + msg


def fake_pe(size=1536, tag=b"MVH-LAB-TEST-BINARY"):
    """Harmless bytes that start like a Windows executable. Not runnable code."""
    body = b"MZ" + b"\x90" * 58 + struct.pack("<I", 64) + b"PE\x00\x00" + tag
    return body + b"\x00" * (size - len(body))


# ---------------------------------------------------------------- scenario helpers

def smb_conn(pcap, t, src, dst, actions, session_id=0x4400000000001):
    """Open TCP 445, negotiate, authenticate, then run each action; return end time."""
    sess = TcpSession(pcap, t, src, dst, 445)
    c = Smb2Client(sess, session_id)
    c.negotiate()
    c.session_setup()
    for act in actions:
        kind = act[0]
        if kind == "tree":
            c.tree_connect(act[1])
        elif kind == "write_file":
            _, unc, fname, data = act
            tid = c.tree_connect(unc)
            fid = c.create(tid, fname, write=True)
            for off in range(0, len(data), 1024):
                c.write(tid, fid, data[off:off + 1024], off)
            c.close_file(tid, fid)
        elif kind == "pipe":
            _, unc, pipe = act
            tid = c.tree_connect(unc)
            fid = c.create(tid, pipe, write=False)
            c.close_file(tid, fid)
    return sess.close()


def rdp_conn(pcap, t, src, dst, user):
    """TPKT + X.224 Connection Request with mstshash cookie and RDP_NEG_REQ, then Connection Confirm."""
    sess = TcpSession(pcap, t, src, dst, 3389)
    cookie = ("Cookie: mstshash=%s\r\n" % user).encode()
    neg_req = struct.pack("<BBHI", 0x01, 0x00, 8, 0x00000003)  # PROTOCOL_SSL | PROTOCOL_HYBRID
    x224 = bytes([0xE0, 0x00, 0x00, 0x00, 0x00, 0x00]) + cookie + neg_req
    cr = bytes([len(x224)]) + x224
    sess.to_server(b"\x03\x00" + struct.pack("!H", 4 + len(cr)) + cr)
    neg_rsp = struct.pack("<BBHI", 0x02, 0x00, 8, 0x00000002)  # server selects PROTOCOL_HYBRID (CredSSP)
    cc_body = bytes([0xD0, 0x00, 0x00, 0x12, 0x34, 0x00]) + neg_rsp
    cc = bytes([len(cc_body)]) + cc_body
    sess.to_client(b"\x03\x00" + struct.pack("!H", 4 + len(cc)) + cc)
    return sess.close()


# ---------------------------------------------------------------- captures

BILL_WS = "10.20.14.37"      # BILL-WS-037, the phished billing clerk's workstation
FS01 = "10.30.0.21"          # file server
DC01 = "10.30.0.10"          # domain controller
JUMP = "10.30.10.5"
BACKUP = "10.30.0.50"
DEPLOY = "10.30.0.60"
IT_WS = "10.20.2.15"         # help desk technician's own workstation

BASE = 1792713600.0          # 2026-10-23 00:00:00 UTC, "last month"


def known_bad(path):
    p = Pcap(path)
    t = BASE + 14 * 3600 + 22 * 60          # day 1, 14:22 UTC

    # Step 4/5: fan-out from the billing workstation to eight peer workstations' ADMIN$ (T1021.002)
    for i, last in enumerate(range(40, 48)):
        t = smb_conn(p, t + 9.0, BILL_WS, "10.20.14.%d" % last,
                     [("tree", r"\\10.20.14.%d\IPC$" % last), ("tree", r"\\10.20.14.%d\ADMIN$" % last)])

    # Step 6: workstation to file server admin share, tool dropped (T1021.002 + T1570)
    t = smb_conn(p, t + 40, BILL_WS, FS01,
                 [("tree", r"\\10.30.0.21\IPC$"),
                  ("write_file", r"\\10.30.0.21\ADMIN$", r"Temp\svcupd.exe", fake_pe())])

    # Step 7: remote service creation through the svcctl pipe, PsExec style (T1569.002)
    t = smb_conn(p, t + 6, BILL_WS, FS01, [("pipe", r"\\10.30.0.21\IPC$", "svcctl")])

    # Step 8: interactive RDP from a billing workstation straight to the file server (T1021.001)
    t = rdp_conn(p, t + 30, BILL_WS, FS01, "hd-tnguyen")

    # Step 10/11: from the file server to the domain controller (T1021.001, T1021.002, T1078.002)
    t = rdp_conn(p, t + 3 * 3600, FS01, DC01, "da-rpatel")
    t = smb_conn(p, t + 120, FS01, DC01, [("tree", r"\\10.30.0.10\C$")])
    p.close()


def known_good(path):
    p = Pcap(path)
    t = BASE + 1 * 3600                     # 01:00 UTC nightly jobs

    # Backup server reads admin shares on servers every night (excluded by ADMIN_SOURCES)
    for srv in (FS01, DC01, "10.30.0.22", "10.30.0.23"):
        t = smb_conn(p, t + 20, BACKUP, srv, [("tree", r"\\%s\ADMIN$" % srv), ("tree", r"\\%s\C$" % srv)])

    # Deployment server pushes an installer and starts it as a service on workstations (excluded)
    for last in (40, 41, 42):
        ws = "10.20.14.%d" % last
        t = smb_conn(p, t + 15, DEPLOY, ws,
                     [("write_file", r"\\%s\ADMIN$" % ws, r"Temp\agent-update.exe", fake_pe(tag=b"MVH-LAB-DEPLOY")),
                      ("pipe", r"\\%s\IPC$" % ws, "svcctl")])

    t = BASE + 9 * 3600                     # business hours

    # Admin RDP that goes through the jump host, as policy requires
    t = rdp_conn(p, t, JUMP, DC01, "da-rpatel")
    t = rdp_conn(p, t + 60, JUMP, FS01, "srv-admin1")

    # Help desk fixes two workstations: admin share use below the fan-out threshold
    t = smb_conn(p, t + 300, IT_WS, "10.20.14.41", [("tree", r"\\10.20.14.41\C$")])
    t = smb_conn(p, t + 240, IT_WS, "10.20.14.44", [("tree", r"\\10.20.14.44\ADMIN$")])

    # Billing clerk's normal day: departmental share (hidden, but not an admin share) and a spreadsheet
    t = smb_conn(p, t + 120, BILL_WS, FS01,
                 [("tree", r"\\10.30.0.21\IPC$"),
                  ("write_file", r"\\10.30.0.21\Billing$", r"Claims\Nov-remits.xlsx",
                   b"PK\x03\x04" + b"\x00" * 900)])
    # Share browsing uses the srvsvc pipe, not svcctl
    t = smb_conn(p, t + 30, BILL_WS, FS01, [("pipe", r"\\10.30.0.21\IPC$", "srvsvc")])
    p.close()


if __name__ == "__main__":
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "evidence", "pcaps")
    os.makedirs(root, exist_ok=True)
    known_bad(os.path.join(root, "known_bad.pcap"))
    known_good(os.path.join(root, "known_good.pcap"))
    print("wrote", os.path.normpath(os.path.join(root, "known_bad.pcap")))
    print("wrote", os.path.normpath(os.path.join(root, "known_good.pcap")))
