"""Makes one Linux container answer like Windows 11 on the network.
It sits between the container's network card and the Linux kernel. For defence in an isolated lab.
Usage: winface.py <card> <ip> <open port> [<open port> ...]"""
import fcntl, os, select, socket, struct, sys

CARD, IP, OPEN = sys.argv[1], socket.inet_aton(sys.argv[2]), {int(p) for p in sys.argv[3:]}
FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32
card = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); card.bind((CARD, 0))
MAC = card.getsockname()[4]
tun = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"win0", 0x1001))     # tun, no extra header
macs, offers, live, ident = {}, {}, set(), [int.from_bytes(os.urandom(2), "big")]

def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def ip_out(dst, proto, body, df=True, tos=0):
    """Windows style: starts at 128 hops and counts packets one by one."""
    ident[0] = (ident[0] + 1) & 0xFFFF
    h = struct.pack("!BBHHHBBH4s4s", 0x45, tos, 20 + len(body), ident[0], 0x4000 if df else 0, 128, proto, 0, IP, dst)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    if dst in macs: card.send(macs[dst] + MAC + b"\x08\0" + h + body)

def tcp(src, dst, sport, dport, seq, ack, flags, win, opts=b"", data=b"", urg=0):
    t = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (20 + len(opts)) // 4 << 4, flags, win, 0, urg) + opts + data
    c = csum(src + dst + struct.pack("!BBH", 0, 6, len(t)) + t)
    return t[:16] + struct.pack("!H", c) + t[18:]

def options(raw):
    i, out = 0, {}
    while i < len(raw) and raw[i]:
        if raw[i] == 1: i += 1; continue
        if i + 1 >= len(raw) or raw[i + 1] < 2: break
        out[raw[i]] = raw[i:i + raw[i + 1]]; i += raw[i + 1]
    return out

def to_kernel(src, seg):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 0, 0x4000, 64, 6, 0, src, IP)
    os.write(tun, h[:10] + struct.pack("!H", csum(h)) + h[12:] + seg)

def from_network(f):
    if f[12:14] == b"\x08\x06" and f[20:22] == b"\0\1" and f[38:42] == IP:          # who has my address?
        card.send(f[6:12] + MAC + b"\x08\x06\0\1\x08\0\6\4\0\2" + MAC + IP + f[22:32]); return
    p = f[14:]
    if f[12:14] != b"\x08\0" or p[16:20] != IP: return
    n = (p[0] & 15) * 4; src, total = p[12:16], struct.unpack("!H", p[2:4])[0]; p = p[:total]; b = p[n:]; macs[src] = f[6:12]
    if p[9] == 1 and b[0] == 8:                                                     # ping
        r = b"\0\0\0\0" + b[4:]; ip_out(src, 1, r[:2] + struct.pack("!H", csum(r)) + r[4:], df=False)
    elif p[9] == 17:                                                                # closed UDP port
        r = b"\3\3\0\0\0\0\0\0" + p; ip_out(src, 1, r[:2] + struct.pack("!H", csum(r)) + r[4:], df=False)
    elif p[9] == 6: from_tcp(src, b)

def from_tcp(src, b):
    sp, dp, seq, ack, off, fl, win, _, urg = struct.unpack("!HHIIBBHHH", b[:20]); n = off >> 4 << 2
    o, data, key, fl = options(b[20:n]), b[n:], (src, sp, dp), fl & 63
    no = lambda s, a, flags: ip_out(src, 6, tcp(IP, src, dp, sp, s, a, flags, 0))
    if dp in OPEN and fl == SYN:
        offers[key] = o; live.add(key)
        keep = b"".join(o[k] for k in (2, 3, 4) if k in o); keep += b"\1" * (-len(keep) % 4)       # no timestamps
        return to_kernel(src, tcp(src, IP, sp, dp, seq, 0, SYN, win, keep))
    if key in live:
        if dp == 445 and data[4:8] == b"\xffSMB" and b"SMB 2." not in data:          # Windows 11 hangs up on SMB1
            live.discard(key); no(ack, seq + len(data), RST | ACK); return to_kernel(src, tcp(src, IP, sp, dp, seq, 0, RST, 0))
        if fl & RST: live.discard(key)
        return to_kernel(src, tcp(src, IP, sp, dp, seq, ack, fl, win, b[20:n], data, urg))
    if fl & RST: return
    if fl == ACK: return no(ack, seq + 2, RST)
    if fl == 0: return no(0, seq, RST | ACK)
    no(0, seq + (2 if dp in OPEN else 1), RST | ACK)

def from_kernel(p):
    if p[0] >> 4 != 4 or p[9] != 6: return
    n = (p[0] & 15) * 4; dst, b = p[16:20], p[n:]
    sp, dp, seq, ack, off, fl, win, _, urg = struct.unpack("!HHIIBBHHH", b[:20]); n = off >> 4 << 2
    opts = b[20:n]
    if fl & (SYN | ACK) == SYN | ACK:                                                # the hello nmap measures
        c = offers.get((dst, dp, sp), {})
        opts = b"\2\4\5\xb4" + (b"\1\3\3\x08" if 3 in c else b"") + (b"\1\1\4\2" if 4 in c else b"")
        win, fl = 0xFFFF, SYN | ACK        # Windows 11 24H2. Windows 10 says 0xFF70 when 3 is not in c
    ip_out(dst, 6, tcp(IP, dst, sp, dp, seq, ack, fl, win, opts, b[n:], urg))

while True:
    for r in select.select([card, tun], [], [])[0]:
        try:
            if r is card:
                f, a = card.recvfrom(65535)
                if a[2] != 4: from_network(f)
            else: from_kernel(os.read(tun, 65535))
        except (OSError, struct.error, IndexError): pass
