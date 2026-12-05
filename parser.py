import argparse
import math
from ipaddress import ip_address


default_port = 80


def parse_args(argv=None):
    parser = argparse.ArgumentParser(prog="traceroute", description="Трассировка маршрута до IP-адреса.")
    parser.add_argument("ip_address", metavar="IP_ADDRESS", help="IPv4- или IPv6-адрес узла")
    parser.add_argument("protocol", choices=("tcp", "udp", "icmp"), help="протокол запроса")

    parser.add_argument("-t", dest="timeout", type=float, default=2.0, help="таймаут в секундах (по умолчанию 2)")
    parser.add_argument("-p", dest="port", type=int, help="порт назначения для TCP или UDP")
    parser.add_argument("-n", dest="max_requests", type=int, default=30, help="максимум запросов (по умолчанию 30)")
    parser.add_argument("-v", dest="verbose", action="store_true", help="показывать номер автономной системы")
    args = parser.parse_args(argv)
    if args.protocol in ("tcp", "udp") and args.port is None:
        args.port = default_port

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("-t должен быть конечным числом больше нуля")
    if not 1 <= args.max_requests <= 255:
        parser.error("-n должен быть от 1 до 255")
    if args.port is not None:
        if args.protocol == "icmp":
            parser.error("-p применяется только к TCP и UDP")
        if not 1 <= args.port <= 65535:
            parser.error("-p должен быть от 1 до 65535")

    try:
        args.ip_address = str(ip_address(args.ip_address))
    except ValueError:
        parser.error(f"некорректный IP-адрес: {args.ip_address!r}")

    return args
