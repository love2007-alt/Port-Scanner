import socket
import threading
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils import get_service_name, grab_banner, resolve_hostname

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8888, 27017, 6379, 5432, 1433, 9200, 11211
]

UDP_COMMON_PORTS = [
    53, 67, 68, 69, 123, 137, 138, 161, 162,
    500, 514, 520, 1194, 1900, 4500, 5353
]

UDP_PROBES = {
    53: (
        b'\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
        b'\x07version\x04bind\x00\x00\x10\x00\x03'
    ),
    123: b'\x1b' + b'\x00' * 47,
    161: (
        b'\x30\x29\x02\x01\x00\x04\x06public\xa0\x1c'
        b'\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00'
        b'\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00'
        b'\x05\x00'
    ),
    137: (
        b'\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
        b'\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00'
        b'\x00\x21\x00\x01'
    ),
    5353: (
        b'\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
        b'\x05_http\x04_tcp\x05local\x00\x00\x0c\x00\x01'
    ),
    1900: (
        b'M-SEARCH * HTTP/1.1\r\n'
        b'HOST: 239.255.255.250:1900\r\n'
        b'MAN: "ssdp:discover"\r\n'
        b'MX: 1\r\n'
        b'ST: ssdp:all\r\n\r\n'
    ),
}

AGGRESSIVE_PROBES = [
    b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    b"GET / HTTP/1.0\r\n\r\n",
    b"\r\n",
    b"HELP\r\n",
]


class ScanResult:
    def __init__(self, port, state, service="", banner="", protocol="TCP"):
        self.port = port
        self.state = state
        self.service = service
        self.banner = banner
        self.protocol = protocol
        self.timestamp = datetime.now().strftime("%H:%M:%S")

    def __repr__(self):
        return f"{self.port}/{self.protocol} [{self.state}] {self.service}"


class PortScanner:
    def __init__(self, target, timeout=1.0, max_threads=100):
        self.target = target
        self.timeout = timeout
        self.max_threads = max_threads
        self.results = []
        self.open_ports = []
        self.closed_ports = 0
        self.filtered_ports = 0
        self.start_time = None
        self.end_time = None
        self.target_ip = None
        self.target_hostname = None
        self.os_guess = "Unknown"
        self._lock = threading.Lock()
        self._scanned_count = 0
        self._total_ports = 0

    def resolve_target(self):
        try:
            info = resolve_hostname(self.target)
            self.target_ip = info["ip"]
            self.target_hostname = info["hostname"]
            return True
        except Exception as e:
            print(f"  [ERROR] Could not resolve target: {e}")
            return False

    def _close(self, sock):
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    def _inc(self):
        with self._lock:
            self._scanned_count += 1

    def tcp_scan_port(self, port):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target_ip, port))

            if result == 0:
                service = get_service_name(port, "tcp")
                banner = grab_banner(sock, port, self.timeout)
                return ScanResult(port, "open", service, banner, "TCP")
            else:
                return ScanResult(port, "closed", "", "", "TCP")

        except socket.timeout:
            return ScanResult(port, "filtered", "", "", "TCP")
        except Exception:
            return ScanResult(port, "filtered", "", "", "TCP")
        finally:
            self._close(sock)
            self._inc()

    def udp_scan_port(self, port):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)

            probe = UDP_PROBES.get(port, b'\x00\x00')
            sock.sendto(probe, (self.target_ip, port))

            try:
                data, _ = sock.recvfrom(1024)
                service = get_service_name(port, "udp")
                banner = data.decode("utf-8", errors="ignore").strip()[:100]
                return ScanResult(port, "open", service, banner, "UDP")

            except socket.timeout:
                return ScanResult(port, "filtered", "", "", "UDP")

        except OSError:
            return ScanResult(port, "closed", "", "", "UDP")
        except Exception:
            return ScanResult(port, "filtered", "", "", "UDP")
        finally:
            self._close(sock)
            self._inc()

    def aggressive_scan_port(self, port):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target_ip, port))

            if result == 0:
                service = get_service_name(port, "tcp")
                banner = grab_banner_aggressive(sock, self.timeout)
                return ScanResult(port, "open", service, banner, "TCP")
            else:
                return ScanResult(port, "closed", "", "", "TCP")

        except socket.timeout:
            return ScanResult(port, "filtered", "", "", "TCP")
        except Exception:
            return ScanResult(port, "filtered", "", "", "TCP")
        finally:
            self._close(sock)
            self._inc()

    def guess_os(self):
        try:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "2", self.target_ip],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines():
                if "ttl=" in line.lower():
                    ttl_token = [x for x in line.split() if "ttl=" in x.lower()][0]
                    ttl = int(ttl_token.split("=")[1])
                    if ttl <= 64:
                        return f"Linux/Unix (TTL={ttl})"
                    elif ttl <= 128:
                        return f"Windows (TTL={ttl})"
                    else:
                        return f"Network Device/Cisco (TTL={ttl})"
        except Exception:
            pass
        return "Unknown"

    def scan_ports(self, ports, scan_mode="tcp", show_progress=True):
        self._total_ports = len(ports)
        self._scanned_count = 0
        self.results = []
        self.open_ports = []
        self.closed_ports = 0
        self.filtered_ports = 0

        if self._total_ports == 0:
            print("  [WARN] No ports to scan.")
            return

        print(f"\n  [{scan_mode.upper()} SCAN] {self._total_ports} ports | "
              f"Target: {self.target_ip} | Threads: {self.max_threads} | Timeout: {self.timeout}s\n")

        if scan_mode == "udp":
            scan_fn = self.udp_scan_port
        elif scan_mode == "aggressive":
            scan_fn = self.aggressive_scan_port
        else:
            scan_fn = self.tcp_scan_port

        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            futures = {executor.submit(scan_fn, port): port for port in ports}

            for future in as_completed(futures):
                result = future.result()
                self.results.append(result)

                if result.state == "open":
                    self.open_ports.append(result)
                elif result.state == "closed":
                    self.closed_ports += 1
                else:
                    self.filtered_ports += 1

                if show_progress:
                    pct = (self._scanned_count / self._total_ports) * 100
                    bar = "█" * int(pct // 5) + "░" * (20 - int(pct // 5))
                    print(f"\r  [{bar}] {pct:.1f}% | Open: {len(self.open_ports)}", end="", flush=True)

        print()

    def get_summary(self):
        duration = round(self.end_time - self.start_time, 2) if (self.start_time and self.end_time) else 0
        return {
            "target": self.target,
            "ip": self.target_ip,
            "hostname": self.target_hostname,
            "total_scanned": len(self.results),
            "open": len(self.open_ports),
            "closed": self.closed_ports,
            "filtered": self.filtered_ports,
            "duration": duration,
            "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "open_ports": self.open_ports,
            "os_guess": self.os_guess,
        }


def grab_banner_aggressive(sock, timeout=2.0):
    try:
        sock.settimeout(timeout)
        try:
            data = sock.recv(2048)
            if data:
                return data.decode("utf-8", errors="ignore").strip()[:300]
        except Exception:
            pass

        for probe in AGGRESSIVE_PROBES:
            try:
                sock.send(probe)
                data = sock.recv(2048)
                if data:
                    return data.decode("utf-8", errors="ignore").strip()[:300]
            except Exception:
                continue
    except Exception:
        pass
    return ""