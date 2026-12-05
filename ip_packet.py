from scapy.all import IP, IPv6


def build_ip_header(ip, ttl):
    if ":" in ip:
        return IPv6(dst=ip, hlim=ttl)
    return IP(dst=ip, ttl=ttl)
