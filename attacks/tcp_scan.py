from scapy.all import IP, TCP, sr

ip = "10.0.2.10"
ports = (1, 200)

answered, unanswered = sr(
    IP(dst=ip)/TCP(sport=40000, dport=ports, flags="S"),
    timeout=2,
    verbose=False,
)

closed = 0
for sent, reply in answered:
    if TCP not in reply:
        continue
    if reply[TCP].flags == "SA":
        print(f"{sent[TCP].dport}/tcp open")
    elif reply[TCP].flags.R:
        closed += 1

print(f"{closed} closed, {len(unanswered)} no answer")