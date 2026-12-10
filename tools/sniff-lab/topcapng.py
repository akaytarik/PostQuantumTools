# Converts a classic little-endian pcap (µs) to pcapng with nanosecond timestamps.
import struct, sys
src, dst = sys.argv[1], sys.argv[2]
d = open(src, "rb").read()
magic, vmaj, vmin, _, _, snap, link = struct.unpack("<IHHiIII", d[:24])
assert magic == 0xA1B2C3D4
def block(t, body):
    pad = (-len(body)) % 4
    n = 12 + len(body) + pad
    return struct.pack("<II", t, n) + body + b"\0" * pad + struct.pack("<I", n)
out = bytearray()
out += block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
opt = struct.pack("<HH", 9, 1) + bytes([9]) + b"\0\0\0" + struct.pack("<HH", 0, 0)  # if_tsresol = 10^-9
out += block(1, struct.pack("<HHI", link, 0, snap) + opt)
i = 24
while i + 16 <= len(d):
    sec, usec, incl, orig = struct.unpack("<IIII", d[i:i + 16])
    data = d[i + 16:i + 16 + incl]
    i += 16 + incl
    ts = sec * 1_000_000_000 + usec * 1000
    body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, incl, orig) + data
    out += block(6, body)
open(dst, "wb").write(out)
