import ipaddress

LAB_NETWORKS = tuple(ipaddress.ip_network(s) for s in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def lab_target(value):
    address = ipaddress.ip_address(value)
    if address.version != 4 or not any(address in network for network in LAB_NETWORKS):
        raise ValueError("Chỉ chấp nhận IPv4 loopback/RFC1918 của lab do nhóm sở hữu.")
    return str(address)


def lab_ports(value, maximum=32):
    ports = sorted(set(int(v.strip()) for v in value.split(",")))
    if not ports or len(ports) > maximum or any(not 1 <= p <= 65535 for p in ports):
        raise ValueError(f"Cần 1-{maximum} cổng cụ thể, trong khoảng 1-65535.")
    return ports
