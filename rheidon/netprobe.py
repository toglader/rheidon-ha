"""Network baseline and local-control-surface probe (stdlib only).

Low-impact probes intended for a laptop on the same Wi-Fi/Ethernet LAN as the charger:
  * interface / route / neighbor inventory
  * ICMP ping sweep of local IPv4 subnet(s); TCP port sweep is opt-in only
  * optional HTTP(S) banner fingerprint of discovered TCP services
  * mDNS and SSDP queries
  * charger SoftAP provisioning check at 192.168.4.1
  * cloud endpoint DNS/TCP reachability (informational)
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import platform
import shutil
import socket
import ssl
import struct
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

DEFAULT_PORTS = [
    22, 23, 53, 80, 443, 502, 1883, 4000, 5000, 554, 7074, 7085,
    8000, 8080, 8081, 8443, 8883, 8888, 9000,
]

MDNS_NAMES = [
    "_services._dns-sd._udp.local",
    "_http._tcp.local",
    "_https._tcp.local",
    "_esphome._tcp.local",
    "_rheidon._tcp.local",
    "_charger._tcp.local",
]


def _run(cmd: list[str], timeout: float = 5.0) -> str:
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return out.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def collect_interfaces() -> dict[str, Any]:
    result: dict[str, Any] = {
        "interfaces": [],
        "routes": [],
        "neighbors": [],
    }
    ip_json = _run(["ip", "-j", "addr"])
    if ip_json:
        try:
            for iface in json.loads(ip_json):
                addrs = []
                for info in iface.get("addr_info", []):
                    addrs.append(
                        {
                            "family": info.get("family"),
                            "address": info.get("local"),
                            "prefixlen": info.get("prefixlen"),
                            "scope": info.get("scope"),
                        }
                    )
                result["interfaces"].append(
                    {
                        "name": iface.get("ifname"),
                        "index": iface.get("ifindex"),
                        "mac": iface.get("address"),
                        "state": iface.get("operstate"),
                        "addresses": addrs,
                    }
                )
        except (json.JSONDecodeError, TypeError):
            pass
    if not result["interfaces"]:
        # Minimal fallback without iproute2 JSON support
        hostname = socket.gethostname()
        try:
            for info in socket.getaddrinfo(hostname, None):
                fam = "inet6" if info[0] == socket.AF_INET6 else "inet"
                result["interfaces"].append(
                    {"name": "unknown", "addresses": [{"family": fam, "address": info[4][0]}]}
                )
        except OSError:
            pass

    route_json = _run(["ip", "-j", "route"])
    if route_json:
        try:
            for r in json.loads(route_json):
                result["routes"].append(
                    {
                        "dst": r.get("dst"),
                        "gateway": r.get("gateway"),
                        "dev": r.get("dev"),
                        "metric": r.get("metric"),
                        "protocol": r.get("protocol"),
                    }
                )
        except (json.JSONDecodeError, TypeError):
            pass
    if not result["routes"]:
        result["routes_text"] = _run(["ip", "route"])

    neigh = _run(["ip", "neigh", "show"])
    for line in neigh.splitlines():
        line = line.strip()
        if line:
            result["neighbors"].append(line)
    return result


def _local_ipv4_networks(interfaces: list[dict[str, Any]]) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    seen = set()
    for iface in interfaces:
        if iface.get("state") in ("DOWN",):
            continue
        name = str(iface.get("name") or "")
        if name in ("lo",):
            continue
        for a in iface.get("addresses", []):
            if a.get("family") != "inet" or not a.get("address"):
                continue
            addr = a["address"]
            prefix = a.get("prefixlen") or 24
            try:
                net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
            except ValueError:
                continue
            if net.is_loopback or net.is_link_local:
                continue
            if net.prefixlen < 24:
                # Avoid sweeping an entire /16 or /8: probe only the /24 slice
                # that contains this laptop's address (where the charger sits).
                net = ipaddress.ip_network(f"{addr}/24", strict=False)
            if str(net) not in seen:
                seen.add(str(net))
                nets.append(net)
    return nets


def _host_list(net: ipaddress.IPv4Network, max_hosts: int) -> list[str]:
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > max_hosts:
        hosts = hosts[:max_hosts]
    return hosts


async def _tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except (OSError, asyncio.TimeoutError, asyncio.CancelledError):
        return False


async def _ping_host(host: str, sem: asyncio.Semaphore, ping_bin: str) -> bool:
    async with sem:
        try:
            proc = await asyncio.create_subprocess_exec(
                ping_bin, "-c", "1", "-W", "1", host,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                rc = await asyncio.wait_for(proc.wait(), timeout=2.5)
            except asyncio.TimeoutError:
                proc.kill()
                return False
            return rc == 0
        except OSError:
            return False


async def _http_banner(host: str, port: int, timeout: float = 2.5) -> dict[str, Any]:
    """Fetch a small HTTP(S) banner for fingerprinting."""
    result: dict[str, Any] = {"port": port}
    try:
        if port in (443, 8443, 8883):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx), timeout=timeout
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        req = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: rheidon-probe/0.1\r\n\r\n"
        writer.write(req.encode())
        await writer.drain()
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        except asyncio.TimeoutError:
            data = b""
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        text = data.decode("utf-8", errors="replace")
        result["banner"] = text[:600]
        first = text.splitlines()[0] if text else ""
        result["status_line"] = first[:200]
    except Exception as exc:  # noqa: BLE001 - best-effort fingerprint
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


async def scan_subnets(
    nets: list[ipaddress.IPv4Network],
    ports: list[int],
    max_hosts: int,
    timeout: float,
    do_ping: bool,
) -> list[dict[str, Any]]:
    hosts: list[str] = []
    for net in nets:
        for h in _host_list(net, max_hosts):
            if h not in hosts:
                hosts.append(h)
    if not hosts:
        return []

    alive_ping: set[str] = set()
    ping_bin = shutil.which("ping")
    if do_ping and ping_bin:
        sem = asyncio.Semaphore(64)
        tasks = [asyncio.create_task(_ping_host(h, sem, ping_bin)) for h in hosts]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for h, ok in zip(hosts, results):
            if ok is True:
                alive_ping.add(h)

    port_sem = asyncio.Semaphore(256)
    host_ports: dict[str, list[int]] = {}

    async def probe(host: str, port: int) -> None:
        async with port_sem:
            if await _tcp_open(host, port, timeout):
                host_ports.setdefault(host, []).append(port)

    tasks = [asyncio.create_task(probe(h, p)) for h in hosts for p in ports]
    await asyncio.gather(*tasks)

    found: list[dict[str, Any]] = []
    for host in sorted(set(alive_ping) | set(host_ports), key=lambda h: tuple(int(x) for x in h.split("."))):
        entry: dict[str, Any] = {"ip": host, "ping": host in alive_ping, "open_ports": sorted(host_ports.get(host, []))}
        if entry["open_ports"]:
            entry["http"] = []
            for p in entry["open_ports"]:
                if p in (80, 443, 8000, 8080, 8081, 8443, 8888, 9000):
                    entry["http"].append(await _http_banner(host, p))
        found.append(entry)
    return found


# ---------------------------------------------------------------------------
# mDNS / SSDP
# ---------------------------------------------------------------------------


def _dns_encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("ascii", errors="ignore")
        if b:
            out += bytes([len(b)]) + b
    return out + b"\x00"


def _dns_read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels = []
    jumped = False
    end_offset = offset
    seen = 0
    while offset < len(packet) and seen < 64:
        seen += 1
        length = packet[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end_offset = offset
            break
        if length & 0xC0 == 0xC0:
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = ptr
            continue
        labels.append(packet[offset + 1 : offset + 1 + length].decode("utf-8", errors="replace"))
        offset += 1 + length
        if not jumped:
            end_offset = offset
    return ".".join(labels), end_offset


def _parse_dns_response(packet: bytes) -> list[dict[str, Any]]:
    if len(packet) < 12:
        return []
    _id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if not (flags & 0x8000):  # not a response
        return []
    offset = 12
    for _ in range(qdcount):
        _, offset = _dns_read_name(packet, offset)
        offset += 4
    records: list[dict[str, Any]] = []
    for _ in range(ancount + nscount + arcount):
        if offset > len(packet):
            break
        name, offset = _dns_read_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata_start = offset
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        value: Any = None
        try:
            if rtype == 1 and len(rdata) == 4:
                value = socket.inet_ntop(socket.AF_INET, rdata)
            elif rtype == 28 and len(rdata) == 16:
                value = socket.inet_ntop(socket.AF_INET6, rdata)
            elif rtype in (2, 5, 12):  # PTR / CNAME / NS
                value, _ = _dns_read_name(packet, rdata_start)
            elif rtype == 33 and len(rdata) >= 6:  # SRV
                prio, weight, port = struct.unpack("!HHH", rdata[:6])
                target, _ = _dns_read_name(packet, rdata_start + 6)
                value = {"priority": prio, "weight": weight, "port": port, "target": target}
            elif rtype == 16:  # TXT
                items = []
                i = 0
                while i < len(rdata):
                    l = rdata[i]
                    items.append(rdata[i + 1 : i + 1 + l].decode("utf-8", errors="replace"))
                    i += 1 + l
                value = items
        except Exception:  # noqa: BLE001
            value = rdata.hex()
        records.append(
            {"name": name, "type": rtype, "class": rclass, "ttl": ttl, "value": value}
        )
    return records


def mdns_query(names: list[str], timeout: float = 2.0) -> dict[str, Any]:
    result: dict[str, Any] = {"queries": names, "records": [], "errors": []}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.bind(("", 0))
        sock.setblocking(False)
    except OSError as exc:
        result["errors"].append(f"ipv4 socket: {exc}")
        return result

    for idx, name in enumerate(names):
        packet = struct.pack("!HHHHHH", idx + 1, 0, 1, 0, 0, 0) + _dns_encode_name(name) + struct.pack("!HH", 12, 1)
        try:
            sock.sendto(packet, ("224.0.0.251", 5353))
        except OSError as exc:
            result["errors"].append(f"send {name}: {exc}")

    deadline = time.time() + timeout
    seen = set()
    while time.time() < deadline:
        remaining = max(0.05, deadline - time.time())
        import select

        readable, _, _ = select.select([sock], [], [], remaining)
        if not readable:
            break
        try:
            data, addr = sock.recvfrom(9000)
        except OSError:
            continue
        for rec in _parse_dns_response(data):
            key = json.dumps(rec, sort_keys=True)
            if key not in seen:
                seen.add(key)
                rec["from"] = addr[0]
                result["records"].append(rec)
    sock.close()

    # Best-effort IPv6 mDNS query
    try:
        s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        s6.bind(("::", 0))
        s6.setblocking(False)
        packet = struct.pack("!HHHHHH", 0x6D64, 0, 1, 0, 0, 0) + _dns_encode_name("_services._dns-sd._udp.local") + struct.pack("!HH", 12, 1)
        s6.sendto(packet, ("ff02::fb", 5353))
        deadline6 = time.time() + min(timeout, 1.0)
        while time.time() < deadline6:
            import select

            r, _, _ = select.select([s6], [], [], max(0.05, deadline6 - time.time()))
            if not r:
                break
            data, addr = s6.recvfrom(9000)
            for rec in _parse_dns_response(data):
                rec["from"] = addr[0]
                rec["via"] = "ipv6"
                result["records"].append(rec)
        s6.close()
    except OSError as exc:
        result["errors"].append(f"ipv6: {exc}")
    return result


def ssdp_search(timeout: float = 2.0) -> dict[str, Any]:
    result: dict[str, Any] = {"responses": [], "errors": []}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "USER-AGENT: rheidon-probe/0.1\r\n\r\n"
    ).encode()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.bind(("", 0))
        sock.setblocking(False)
        sock.sendto(msg, ("239.255.255.250", 1900))
    except OSError as exc:
        result["errors"].append(str(exc))
        return result
    deadline = time.time() + timeout
    seen = set()
    import select

    while time.time() < deadline:
        r, _, _ = select.select([sock], [], [], max(0.05, deadline - time.time()))
        if not r:
            break
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            continue
        text = data.decode("utf-8", errors="replace")
        key = (addr[0], text)
        if key in seen:
            continue
        seen.add(key)
        headers: dict[str, str] = {}
        for line in text.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        result["responses"].append({"from": addr[0], "headers": headers, "raw": text[:1200]})
    sock.close()
    return result


# ---------------------------------------------------------------------------
# Charger SoftAP provisioning check + cloud reachability
# ---------------------------------------------------------------------------


def _sync_http_get(host: str, port: int, path: str, timeout: float = 2.0, use_tls: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {"url": f"{'https' if use_tls else 'http'}://{host}:{port}{path}"}
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        req = f"GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        sock.sendall(req.encode())
        chunks = []
        sock.settimeout(timeout)
        while True:
            try:
                chunk = sock.recv(2048)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            if sum(len(c) for c in chunks) > 8192:
                break
        sock.close()
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        result["raw"] = raw[:2048]
        head, _, body = raw.partition("\r\n\r\n")
        result["status_line"] = head.splitlines()[0] if head else ""
        result["body"] = body[:1024]
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def check_ap_mode() -> dict[str, Any]:
    host = "192.168.4.1"
    out: dict[str, Any] = {"host": host, "reachable": False, "ports": {}}
    for port in (80, 443):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.8)
        try:
            ok = sock.connect_ex((host, port)) == 0
        except OSError:
            ok = False
        finally:
            sock.close()
        out["ports"][str(port)] = ok
        if ok:
            out["reachable"] = True
    if out["ports"].get("80"):
        out["status"] = _sync_http_get(host, 80, "/status")
        out["scan"] = _sync_http_get(host, 80, "/scan")
    elif out["ports"].get("443"):
        out["status"] = _sync_http_get(host, 443, "/status", use_tls=True)
    return out


def check_cloud() -> dict[str, Any]:
    host = "api.rheidon-tech.com"
    out: dict[str, Any] = {"host": host, "addresses": [], "tcp_443": False}
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        out["addresses"] = sorted({i[4][0] for i in infos})
    except OSError as exc:
        out["dns_error"] = str(exc)
        return out
    try:
        sock = socket.create_connection((host, 443), timeout=2.5)
        sock.close()
        out["tcp_443"] = True
    except OSError as exc:
        out["tcp_error"] = str(exc)
    return out


# ---------------------------------------------------------------------------
# Report rendering / top-level runner
# ---------------------------------------------------------------------------


async def _run_async(args: Any) -> dict[str, Any]:
    inv = collect_interfaces()
    nets = _local_ipv4_networks(inv["interfaces"])
    # No TCP port sweep by default. The charger has no open ports, and the
    # local-network control path we test is the charger connecting OUT to a
    # local OCPP server (see `ocpp listen`).
    do_port_scan = bool(getattr(args, "scan_ports", False) or getattr(args, "ports", None))
    ports: list[int] = []
    if do_port_scan:
        raw_ports = getattr(args, "ports", None)
        ports = (
            [int(p) for p in raw_ports.split(",") if p.strip()]
            if raw_ports
            else list(DEFAULT_PORTS)
        )
    t0 = time.time()
    hosts = await scan_subnets(
        nets,
        ports,
        max_hosts=getattr(args, "max_hosts", 254),
        timeout=getattr(args, "tcp_timeout", 0.35),
        do_ping=not getattr(args, "no_ping", False),
    )
    scan_elapsed = round(time.time() - t0, 2)
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
        "inventory": inv,
        "scanned_subnets": [str(n) for n in nets],
        "tcp_port_scan": do_port_scan,
        "scanned_ports": ports,
        "subnet_scan_seconds": scan_elapsed,
        "hosts": hosts,
        "mdns": mdns_query(MDNS_NAMES, timeout=getattr(args, "mdns_timeout", 2.0)),
        "ssdp": ssdp_search(timeout=getattr(args, "ssdp_timeout", 2.0)),
        "ap_mode_192_168_4_1": check_ap_mode(),
        "cloud_reachability": check_cloud(),
    }


def run_probe(args: Any) -> dict[str, Any]:
    return asyncio.run(_run_async(args))


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# Rheidon probe report")
    lines.append("")
    lines.append(f"- Timestamp (UTC): `{report.get('timestamp_utc')}`")
    h = report.get("host", {})
    lines.append(f"- Host: `{h.get('hostname')}` ({h.get('platform')}, Python {h.get('python')})")
    lines.append(f"- Scanned subnets: `{', '.join(report.get('scanned_subnets', [])) or 'none'}`")
    if report.get("tcp_port_scan"):
        lines.append(f"- TCP port probe: `enabled` ports={report.get('scanned_ports')}")
    else:
        lines.append("- TCP port probe: `disabled` (use `--scan-ports` only if explicitly needed)")
    lines.append(f"- Scan duration: `{report.get('subnet_scan_seconds')}s`")
    lines.append("")

    lines.append("## Interfaces")
    for iface in report.get("inventory", {}).get("interfaces", []):
        addrs = ", ".join(
            f"{a.get('family')}:{a.get('address')}/{a.get('prefixlen')}"
            for a in iface.get("addresses", [])
        )
        lines.append(f"- **{iface.get('name')}** state={iface.get('state')} mac={iface.get('mac')} :: {addrs}")
    lines.append("")

    lines.append("## Routes")
    for r in report.get("inventory", {}).get("routes", []):
        lines.append(f"- dst={r.get('dst')} dev={r.get('dev')} gateway={r.get('gateway')} metric={r.get('metric')}")
    if report.get("inventory", {}).get("routes_text"):
        lines.append("```")
        lines.append(report["inventory"]["routes_text"])
        lines.append("```")
    lines.append("")

    lines.append("## Neighbors (ARP/NDP cache)")
    for n in report.get("inventory", {}).get("neighbors", []):
        lines.append(f"- `{n}`")
    lines.append("")

    lines.append("## Hosts found on local subnet(s)")
    hosts = report.get("hosts", [])
    if not hosts:
        lines.append("- No hosts responded to ping or TCP probes.")
    for entry in hosts:
        status = []
        if entry.get("ping"):
            status.append("ping")
        if entry.get("open_ports"):
            status.append(f"open={entry['open_ports']}")
        lines.append(f"- **{entry['ip']}** — {', '.join(status) or 'no response'}")
        for http in entry.get("http", []):
            if http.get("status_line") or http.get("banner"):
                lines.append(f"  - port {http['port']}: `{http.get('status_line') or http.get('error')}`")
    lines.append("")

    lines.append("## mDNS")
    mdns = report.get("mdns", {})
    if not mdns.get("records"):
        lines.append("- No mDNS records received.")
    for rec in mdns.get("records", []):
        lines.append(f"- {rec.get('name')} type={rec.get('type')} value={rec.get('value')} from={rec.get('from')}")
    if mdns.get("errors"):
        lines.append(f"- errors: {mdns['errors']}")
    lines.append("")

    lines.append("## SSDP")
    ssdp = report.get("ssdp", {})
    if not ssdp.get("responses"):
        lines.append("- No SSDP responses received.")
    for resp in ssdp.get("responses", []):
        lines.append(f"- from {resp.get('from')}: {resp.get('headers')}")
    if ssdp.get("errors"):
        lines.append(f"- errors: {ssdp['errors']}")
    lines.append("")

    lines.append("## Charger SoftAP provisioning check (192.168.4.1)")
    ap = report.get("ap_mode_192_168_4_1", {})
    lines.append(f"- reachable: `{ap.get('reachable')}` ports={ap.get('ports')}")
    for key in ("status", "scan"):
        if key in ap:
            lines.append(f"- `GET /{key}`: `{ap[key].get('status_line') or ap[key].get('error')}` body=`{str(ap[key].get('body',''))[:200]}`")
    lines.append("")

    lines.append("## Cloud reachability (informational)")
    cloud = report.get("cloud_reachability", {})
    lines.append(f"- `{cloud.get('host')}` addresses={cloud.get('addresses')} tcp_443={cloud.get('tcp_443')}")
    lines.append("")

    lines.append("## Interpretation")
    lines.append(
        "- No TCP port sweep was performed by default (the WB500's station Wi-Fi interface "
        "has no open control ports). The primary local-network candidate is OCPP external "
        "management: newer WB500-11K revisions connect outbound to a local ws:// OCPP server "
        "configured in the app (`python3 rheidon_toolkit.py ocpp listen`)."
    )
    lines.append(
        "- If the app has no OCPP / External management entry, local control options are "
        "BLE A002 (deferred) or the cloud API as fallback."
    )
    lines.append("")
    return "\n".join(lines)
