from scapy.all import ICMP, IPv6, ICMPv6DestUnreach, ICMPv6EchoReply, ICMPv6EchoRequest, sr1
from ip_packet import build_ip_header


def send_icmp_request(ip, ttl, timeout):
    header = build_ip_header(ip, ttl)
    if isinstance(header, IPv6):
        packet = header / ICMPv6EchoRequest(seq=ttl)
    else:
        packet = header / ICMP(type=8, seq=ttl)
    response = sr1(packet, timeout=timeout, verbose=False)
    if response is None:
        return None

    time_ms = (response.time - packet.sent_time) * 1000
    response_ip = response.src
    protocol_response = response.payload
    if isinstance(protocol_response, ICMP):
        finished = protocol_response.type == 3 or (protocol_response.type == 0 and response_ip == ip)
    else:
        finished = (isinstance(protocol_response, ICMPv6DestUnreach)
                    or (isinstance(protocol_response, ICMPv6EchoReply) and response_ip == ip))
    return response_ip, finished, time_ms
