import socket
import re

SERVICE_MAP = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    69: "TFTP",
    79: "Finger",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    111: "RPC",
    119: "NNTP",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IKE-VPN",
    514: "Syslog",
    520: "RIP",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1194: "OpenVPN",
    1433: "MSSQL",
    1521: "Oracle-DB",
    1723: "PPTP-VPN",
    1900: "SSDP-UPnP",
    3306: "MySQL",
    3389: "RDP",
    4500: "IPSec-NAT-T",
    5060: "SIP",
    5353: "mDNS",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "Dev-Server",
    9050: "Tor",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

BANNER_COMMANDS = {
    21: b"",
    22: b"",
    80: b"HEAD / HTTP/1.0\r\n\r\n",
    443: b"",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    3306: b"",
    6379: b"PING\r\n",
}

VALID_TARGET_RE = re.compile(r"^[a-zA-Z0-9.\-:]+$")


def get_service_name(port, protocol="tcp"):
    if port in SERVICE_MAP:
        return SERVICE_MAP[port]
    try:
        return socket.getservbyport(port, protocol).upper()
    except Exception:
        return "Unknown"


def grab_banner(sock, port, timeout=1.0):
    try:
        sock.settimeout(timeout)

        if port in BANNER_COMMANDS and BANNER_COMMANDS[port]:
            sock.send(BANNER_COMMANDS[port])

        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        banner = " | ".join(line.strip() for line in banner.split("\n") if line.strip())
        return banner[:200]

    except Exception:
        return ""


def resolve_hostname(target):
    try:
        ip = socket.gethostbyname(target)
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = target
        return {"ip": ip, "hostname": hostname}
    except socket.gaierror:
        raise Exception(f"Cannot resolve hostname: {target}")


def parse_port_range(port_input):
    ports = set()
    parts = port_input.replace(" ", "").split(",")

    for part in parts:
        if not part:
            continue

        if "-" in part:
            bounds = part.split("-", 1)
            try:
                start, end = int(bounds[0]), int(bounds[1])
                if start > end:
                    start, end = end, start
                    print(f"  [WARN] Range '{part}' was reversed, auto-corrected to {start}-{end}.")
                if 1 <= start <= 65535 and 1 <= end <= 65535:
                    ports.update(range(start, end + 1))
                else:
                    print(f"  [WARN] Range '{part}' outside 1-65535, skipping.")
            except ValueError:
                print(f"  [WARN] Invalid range: {part}, skipping.")
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
                else:
                    print(f"  [WARN] Port '{part}' outside 1-65535, skipping.")
            except ValueError:
                print(f"  [WARN] Invalid port: {part}, skipping.")

    return sorted(ports)


def is_valid_target(target):
    if not target or len(target) > 253:
        return False
    if not VALID_TARGET_RE.match(target):
        return False
    return True


def format_duration(seconds):
    if seconds < 60:
        return f"{seconds:.2f} seconds"
    minutes = int(seconds // 60)
    secs = seconds % 60
    return f"{minutes}m {secs:.1f}s"