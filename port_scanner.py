import socket
from common_ports import ports_and_services


def _looks_like_ip(value):
    chunks = value.split(".")
    if len(chunks) != 4:
        return False
    for chunk in chunks:
        if not chunk.isdigit():
            return False
        if not 0 <= int(chunk) <= 255:
            return False
    return True


def _resolve(target):
    try:
        return socket.gethostbyname(target), None
    except (socket.gaierror, socket.error, UnicodeError):
        if _has_ip_shape(target):
            return None, "Error: Invalid IP address"
        return None, "Error: Invalid hostname"


def _has_ip_shape(target):
    parts = target.split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts)


def _scan(ip):
    found = []
    for port in range(_scan.lo, _scan.hi + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            if s.connect_ex((ip, port)) == 0:
                found.append(port)
    return found


def _describe(target, ip, found):
    if _has_ip_shape(target):
        try:
            name = socket.gethostbyaddr(ip)[0]
            head = "Open ports for {} ({})".format(name, ip)
        except socket.herror:
            head = "Open ports for {}".format(ip)
    else:
        head = "Open ports for {} ({})".format(target, ip)

    rows = [head, "PORT     SERVICE"]
    for port in found:
        rows.append("{:<9}{}".format(port, ports_and_services.get(port, "")))
    return "\n".join(rows)


def get_open_ports(target, port_range, verbose=False):
    ip, error = _resolve(target)
    if error:
        return error

    _scan.lo, _scan.hi = port_range[0], port_range[1]
    found = _scan(ip)

    if verbose:
        return _describe(target, ip, found)
    return found
