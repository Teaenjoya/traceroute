from scapy.all import ICMP, ICMPv6DestUnreach, ICMPv6TimeExceeded, TCP, sr1
from ip_packet import build_ip_header


def send_tcp_request(ip, ttl, timeout, port):
    packet = build_ip_header(ip, ttl) / TCP(dport=port, flags="S", seq=ttl)
    response = sr1(packet, timeout=timeout, verbose=False)
    if response is None:
        return None

    response_ip = response.src
    protocol_response = response.payload
    if isinstance(protocol_response, ICMP):
        finished = protocol_response.type == 3
    elif isinstance(protocol_response, (ICMPv6TimeExceeded, ICMPv6DestUnreach)):
        finished = isinstance(protocol_response, ICMPv6DestUnreach)
    elif isinstance(protocol_response, TCP):
        finished = (response_ip == ip
                    and (protocol_response.flags.R or (protocol_response.flags.S and protocol_response.flags.A)))
    else:
        return None

    time_ms = (response.time - packet.sent_time) * 1000
    return response_ip, finished, time_ms
