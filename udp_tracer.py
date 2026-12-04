from scapy.all import ICMP, IP, UDP, sr1


start_port = 49512


def send_udp_request(ip, ttl, timeout, port):
    packet = IP(dst=ip, ttl=ttl) / UDP(sport=start_port + ttl, dport=port)
    response = sr1(packet, timeout=timeout, verbose=False)
    if response is None:
        return None

    response_ip = response[IP].src
    protocol_response = response[IP].payload
    if isinstance(protocol_response, ICMP):
        finished = protocol_response.type == 3
    elif isinstance(protocol_response, UDP):
        finished = response_ip == ip
    else:
        return None

    time_ms = (response.time - packet.sent_time) * 1000
    return response_ip, finished, time_ms
