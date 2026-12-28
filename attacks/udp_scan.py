from scapy.all import IP, UDP, ICMP, sr

ip = "10.0.2.10"
ports = (1, 200)

answered, unanswered = sr(
    IP(dst=ip)/UDP(sport=40000, dport=ports),
    timeout=2,
    verbose=False,
)

closed = 0
for sent, reply in answered:
    if ICMP in reply:
        if reply[ICMP].type == 3 and reply[ICMP].code == 3:
            closed += 1
    elif UDP in reply:
        print(f"{sent[UDP].dport}/udp open")

print(f"{closed} closed, {len(unanswered)} open or filtered (no answer)")