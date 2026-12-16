"""Replay crafted captures through the rules and check what fires.

Needs suricata on PATH and scapy. Run from the repository root:
    python tests/replay.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap

ATTACKER, VICTIM = "192.168.154.10", "192.168.154.20"
RULES = Path("rules/custom.rules").resolve()


def connection(sport, dport, payloads=()):
    """A TCP handshake followed by client data, each segment acknowledged."""
    c = Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=sport, dport=dport, window=65535)
    s = Ether() / IP(src=VICTIM, dst=ATTACKER) / TCP(sport=dport, dport=sport, window=65535)

    def pkt(base, flags, seq, ack, data=b""):
        p = base.copy()
        p[TCP].flags, p[TCP].seq, p[TCP].ack = flags, seq, ack
        return p / Raw(data) if data else p

    seq, ack = 1001, 5001
    packets = [pkt(c, "S", 1000, 0), pkt(s, "SA", 5000, seq), pkt(c, "A", seq, ack)]
    for data in payloads:
        packets.append(pkt(c, "PA", seq, ack, data))
        seq += len(data)
        packets.append(pkt(s, "A", ack, seq))
    return packets


def smb(command):
    body = b"\xffSMB" + bytes([command]) + b"\x00" * 40
    return len(body).to_bytes(4, "big") + body


def http(request):
    return connection(40000, 80, [request.encode()])


def post(length):
    return http(f"POST /upload HTTP/1.1\\r\\nHost: v\\r\\nContent-Length: {length}\\r\\n\\r\\n" + "x" * min(length, 1000))


def alerts(packets):
    with tempfile.TemporaryDirectory() as tmp:
        capture = Path(tmp) / "case.pcap"
        wrpcap(str(capture), packets)
        subprocess.run(
            ["suricata", "-r", str(capture), "-S", str(RULES), "-l", tmp, "-k", "none",
             "-c", "/etc/suricata/suricata.yaml"],
            check=True, capture_output=True,
        )
        events = (Path(tmp) / "eve.json").read_text().splitlines()
    return {e["alert"]["signature_id"] for e in map(json.loads, events) if e.get("event_type") == "alert"}


CASES = [
    # name, traffic, rule id, should it fire
    ("ordinary URL stays quiet", http("GET /index.php?page=home HTTP/1.1\\r\\nHost: v\\r\\n\\r\\n"), 1000004, False),
    (";id in URL alerts", http("GET /ping.php?host=127.0.0.1;id HTTP/1.1\\r\\nHost: v\\r\\n\\r\\n"), 1000004, True),
    ("small POST stays quiet", post(12), 1000017, False),
    ("500 KB POST alerts", post(500000), 1000017, True),
    ("one SSH login stays quiet", connection(40000, 22, [b"x" * 80] * 20), 1000008, False),
    ("six SSH connections alert", [p for i in range(6) for p in connection(40000 + i, 22)], 1000008, True),
    ("one RDP session stays quiet", connection(40000, 3389, [b"x" * 80] * 20), 1000009, False),
    ("six RDP connections alert", [p for i in range(6) for p in connection(40000 + i, 3389)], 1000009, True),
    ("SMB1 negotiate stays quiet", connection(40000, 445, [smb(0x72)]), 1000007, False),
    ("SMB1 Trans2 Secondary alerts", connection(40000, 445, [smb(0x33)]), 1000007, True),
    ("small HTTPS upload stays quiet", connection(40000, 443, [b"x" * 16000] * 10), 1000019, False),
    ("11 MB HTTPS upload alerts", connection(40000, 443, [b"x" * 16000] * 700), 1000019, True),
]

failed = 0
for name, packets, sid, expected in CASES:
    fired = sid in alerts(packets)
    failed += fired != expected
    print(("ok  " if fired == expected else "FAIL"), name)
sys.exit(1 if failed else 0)
