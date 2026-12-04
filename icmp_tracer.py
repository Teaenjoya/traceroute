from scapy.all import ICMP, IP, sr1


def send_icmp_request(ip, ttl, timeout):
    packet = IP(dst=ip, ttl=ttl) / ICMP(type=8, seq=ttl)
    response = sr1(packet, timeout=timeout, verbose=False)
    if response is None:
        return None

    time_ms = (response.time - packet.sent_time) * 1000
    response_ip = response[IP].src
    response_type = response[ICMP].type
    finished = response_type == 3 or (response_type == 0 and response_ip == ip)
    return response_ip, finished, time_ms
