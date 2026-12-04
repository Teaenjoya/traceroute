from scapy.all import ICMP, IP, sr1


def send_icmp_request(ip, timeout):
    packet = IP(dst=ip, ttl=1) / ICMP(type=8)
    return sr1(packet, timeout=timeout, verbose=False)
