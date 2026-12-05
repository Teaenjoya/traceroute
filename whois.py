import socket
from ipaddress import ip_address


whois_server = ("whois.cymru.com", 43)


def get_asn(ip):
    if not ip_address(ip).is_global:
        return "-"

    try:
        with socket.create_connection(whois_server, timeout=3) as client:
            client.sendall(f"{ip}\r\n".encode("ascii"))
            with client.makefile("r", encoding="utf-8", errors="replace") as response:
                for line in response:
                    asn, separator, _ = line.partition("|")
                    asn = asn.strip()
                    if separator and asn.isdecimal():
                        return f"AS{asn}"
    except OSError:
        return "-"

    return "-"
