from scapy.all import ICMP, IP, sr1


def send_icmp_request(ip, ttl, timeout):
    packet = IP(dst=ip, ttl=ttl) / ICMP(type=8, seq=ttl)
    response = sr1(packet, timeout=timeout, verbose=False)
    if response is None:
        return None

    time_ms = (response.time - packet.sent_time) * 1000
    return response[IP].src, response[ICMP].type, time_ms


def trace_icmp(ip, max_requests, timeout):
    for ttl in range(1, max_requests + 1):
        result = send_icmp_request(ip, ttl, timeout)
        if result is None:
            print(f"{ttl} *")
            continue

        response_ip, response_type, time_ms = result
        print(f"{ttl} {response_ip} {time_ms:.2f}")
        if response_type == 3 or (response_type == 0 and response_ip == ip):
            break
