# Minimal loopback packet capture (AF_PACKET) writing a classic pcap file.
import socket, struct, sys, time, signal
out, iface = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "lo")
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, 33, 64 * 1024 * 1024)  # SO_RCVBUFFORCE
s.bind((iface, 0))
s.settimeout(0.3)
f = open(out, "wb")
f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
stop = False
def h(*a):
    global stop
    stop = True
signal.signal(signal.SIGTERM, h)
signal.signal(signal.SIGINT, h)
n = 0
while not stop:
    try:
        data, addr = s.recvfrom(262144)
    except socket.timeout:
        continue
    if addr[2] == socket.PACKET_OUTGOING:
        continue
    ts = time.time()
    sec = int(ts)
    usec = int((ts - sec) * 1e6)
    f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
    f.write(data)
    n += 1
f.close()
print("captured", n, "packets", file=sys.stderr)
