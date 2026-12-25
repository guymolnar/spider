import random
import time
from scapy.all import BOOTP, DHCP, Ether, IP, UDP, sendp

iface = "eth0"
count = 500       
inter = 0.01       


def random_mac():
    return bytes([0x02] + [random.randrange(256) for _ in range(5)])


for _ in range(count):
    mac = random_mac()
    packet = (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=mac, xid=random.getrandbits(32))
        / DHCP(options=[("message-type", "discover"), "end"])
    )
    sendp(packet, iface=iface, verbose=False)
    time.sleep(inter)