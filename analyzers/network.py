"""Enhanced PCAP/network analyzer — HTTP, DNS tunneling, credentials, protocols."""
from __future__ import annotations

import re
import socket
import struct
from collections import Counter
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport
from specter.core.tooling import run_tool
from specter.utils.files import detect_encoded_blobs, extract_strings

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAPNG_MAGIC = 0x0A0D0D0A

# Credential extraction patterns in cleartext protocols
CRED_PATTERNS = [
    (re.compile(rb'(?:USER|Username|user)\s*[: ]+([^\r\n\x00]{1,64})', re.IGNORECASE), 'username'),
    (re.compile(rb'(?:PASS|Password|passwd)\s*[: ]+([^\r\n\x00]{1,64})', re.IGNORECASE), 'password'),
    (re.compile(rb'Authorization:\s*Basic\s+([A-Za-z0-9+/=]{8,100})', re.IGNORECASE), 'http_basic_auth'),
    (re.compile(rb'Authorization:\s*Bearer\s+([A-Za-z0-9._\-]{8,300})', re.IGNORECASE), 'http_bearer_token'),
    (re.compile(rb'Cookie:\s*([^\r\n]{8,200})', re.IGNORECASE), 'http_cookie'),
    (re.compile(rb'Set-Cookie:\s*([^\r\n]{8,200})', re.IGNORECASE), 'http_set_cookie'),
    (re.compile(rb'api[_\-]?key\s*[=:]\s*([^\r\n\x00&]{4,80})', re.IGNORECASE), 'api_key'),
    (re.compile(rb'token\s*[=:]\s*([^\r\n\x00&]{4,80})', re.IGNORECASE), 'token'),
    # FTP
    (re.compile(rb'^USER ([^\r\n]+)', re.MULTILINE), 'ftp_user'),
    (re.compile(rb'^PASS ([^\r\n]+)', re.MULTILINE), 'ftp_pass'),
    # SMTP
    (re.compile(rb'AUTH LOGIN\r\n([A-Za-z0-9+/=]+)', re.IGNORECASE), 'smtp_auth_b64'),
    # HTTP form data
    (re.compile(rb'(?:username|user|email|login)=([^&\r\n\x00]{1,80})', re.IGNORECASE), 'form_user'),
    (re.compile(rb'(?:password|pass|pwd)=([^&\r\n\x00]{1,80})', re.IGNORECASE), 'form_pass'),
]

# DNS tunneling heuristics
DNS_TUNNEL_THRESHOLD = 50  # domains longer than this are suspicious
ENTROPY_THRESHOLD = 3.8    # High entropy subdomain suggests encoding

# Flag patterns in network data
FLAG_PATTERNS = [
    re.compile(rb'flag\{[^}]{1,100}\}', re.IGNORECASE),
    re.compile(rb'[A-Z]{2,8}\{[^}]{1,60}\}'),
    re.compile(rb'CTF\{[^}]{1,60}\}', re.IGNORECASE),
]

# Protocol port map
PORT_MAP = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
    445: 'SMB', 3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis',
    8080: 'HTTP-alt', 8443: 'HTTPS-alt', 3389: 'RDP',
    4444: 'Metasploit-default', 1337: 'CTF-leet', 31337: 'Elite-backdoor',
}


def _domain_entropy(domain: str) -> float:
    if not domain:
        return 0.0
    counts = Counter(domain.lower())
    total = len(domain)
    return -sum((c / total) * __import__('math').log2(c / total) for c in counts.values())


def _parse_dns_question(payload: bytes) -> str | None:
    if len(payload) < 12:
        return None
    qdcount = struct.unpack('>H', payload[4:6])[0]
    if qdcount < 1:
        return None
    offset = 12
    labels = []
    visited = set()
    while offset < len(payload):
        if offset in visited:
            break
        visited.add(offset)
        length = payload[offset]
        if length == 0:
            break
        if length & 0xc0 == 0xc0:  # Pointer
            break
        offset += 1
        if offset + length > len(payload):
            break
        labels.append(payload[offset:offset + length].decode('utf-8', errors='replace'))
        offset += length
    return '.'.join(labels) if labels else None


def _parse_ipv4_packet(frame: bytes) -> dict | None:
    if len(frame) < 34:
        return None
    ethertype = struct.unpack('!H', frame[12:14])[0]
    if ethertype != 0x0800:
        return None
    ip_start = 14
    version_ihl = frame[ip_start]
    ihl = (version_ihl & 0x0F) * 4
    if len(frame) < ip_start + ihl + 8:
        return None
    proto = frame[ip_start + 9]
    src = socket.inet_ntoa(frame[ip_start + 12:ip_start + 16])
    dst = socket.inet_ntoa(frame[ip_start + 16:ip_start + 20])
    transport_start = ip_start + ihl
    result = {'src': src, 'dst': dst, 'proto': proto}
    if proto == 6 and len(frame) >= transport_start + 20:
        src_port, dst_port = struct.unpack('!HH', frame[transport_start:transport_start + 4])
        data_offset = (frame[transport_start + 12] >> 4) * 4
        payload = frame[transport_start + data_offset:]
        result.update({'src_port': src_port, 'dst_port': dst_port, 'payload': payload})
    elif proto == 17 and len(frame) >= transport_start + 8:
        src_port, dst_port = struct.unpack('!HH', frame[transport_start:transport_start + 4])
        payload = frame[transport_start + 8:]
        result.update({'src_port': src_port, 'dst_port': dst_port, 'payload': payload})
    return result


def _http_extension(headers: bytes) -> str:
    text = headers.decode('utf-8', errors='replace').lower()
    content_type_map = {
        'image/png': 'png', 'image/jpeg': 'jpg', 'image/gif': 'gif',
        'image/bmp': 'bmp', 'image/webp': 'webp',
        'text/html': 'html', 'text/plain': 'txt', 'text/xml': 'xml',
        'application/json': 'json', 'application/zip': 'zip',
        'application/pdf': 'pdf', 'application/octet-stream': 'bin',
        'application/x-executable': 'exe',
        'audio/mpeg': 'mp3', 'audio/wav': 'wav',
        'video/mp4': 'mp4', 'video/x-matroska': 'mkv',
    }
    for ct, ext in content_type_map.items():
        if ct in text:
            return ext
    return 'bin'


def parse_pcap(path: Path, collect_http_objects: bool = False,
               collect_payloads: bool = False) -> dict:
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError('Truncated PCAP')
    magic = struct.unpack('<I', data[:4])[0]
    if magic == PCAPNG_MAGIC:
        return {'pcapng': True, 'packets': 0, 'endpoints': [], 'dns': [],
                'http': [], 'payload_strings': [], 'http_objects': [],
                'payload_bytes': [], 'credentials': [], 'flags': [], 'protocols': {}}
    endian = '<' if magic == PCAP_MAGIC_LE else '>'
    if magic not in {PCAP_MAGIC_LE, PCAP_MAGIC_BE}:
        raise ValueError('Unsupported capture format')

    offset = 24
    endpoints: Counter = Counter()
    dns_queries: list[str] = []
    http_lines: list[str] = []
    payload_strings: list[str] = []
    packets = 0
    http_objects: list[dict] = []
    payload_bytes: list[bytes] = []
    credentials: list[dict] = []
    flags_in_traffic: list[str] = []
    protocols: Counter = Counter()
    suspicious_dns: list[dict] = []

    while offset + 16 <= len(data):
        _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack(f'{endian}IIII', data[offset:offset + 16])
        offset += 16
        frame = data[offset:offset + incl_len]
        offset += incl_len
        packets += 1
        parsed = _parse_ipv4_packet(frame)
        if not parsed:
            continue

        endpoints.update([str(parsed['src']), str(parsed['dst'])])
        payload = parsed.get('payload', b'')
        src_port = int(parsed.get('src_port', 0))
        dst_port = int(parsed.get('dst_port', 0))

        # Protocol identification
        for port, proto_name in PORT_MAP.items():
            if src_port == port or dst_port == port:
                protocols[proto_name] += 1
                break

        # DNS
        if src_port == 53 or dst_port == 53:
            qname = _parse_dns_question(payload)
            if qname:
                dns_queries.append(qname)
                # DNS tunneling detection
                subdomain = qname.split('.')[0] if '.' in qname else qname
                if len(qname) > DNS_TUNNEL_THRESHOLD or _domain_entropy(subdomain) > ENTROPY_THRESHOLD:
                    suspicious_dns.append({
                        'domain': qname[:100],
                        'length': len(qname),
                        'entropy': round(_domain_entropy(subdomain), 3),
                    })

        # HTTP
        if payload.startswith((b'GET ', b'POST ', b'PUT ', b'HEAD ', b'DELETE ', b'HTTP/')):
            http_lines.append(payload[:200].decode('utf-8', errors='replace'))
            if collect_http_objects and payload.startswith(b'HTTP/') and b'\r\n\r\n' in payload:
                headers, body = payload.split(b'\r\n\r\n', 1)
                if body:
                    http_objects.append({
                        'headers': headers.decode('utf-8', errors='replace'),
                        'body': body,
                        'extension': _http_extension(headers),
                    })

        # Credential extraction
        for pat, label in CRED_PATTERNS:
            for m in pat.finditer(payload):
                val = m.group(1).decode('utf-8', errors='replace').strip()
                if val and len(val) > 2:
                    entry = {'type': label, 'value': val[:80],
                             'src': parsed['src'], 'dst': parsed['dst']}
                    if entry not in credentials:
                        credentials.append(entry)
                    if len(credentials) >= 50:
                        break

        # Flag hunting
        for pat in FLAG_PATTERNS:
            for m in pat.finditer(payload):
                val = m.group().decode('utf-8', errors='replace')
                if val not in flags_in_traffic:
                    flags_in_traffic.append(val)

        # Strings from payload
        payload_strings.extend(extract_strings(payload[:512], limit=5))
        if collect_payloads and payload:
            payload_bytes.append(bytes(payload))

    return {
        'pcapng': False,
        'packets': packets,
        'endpoints': endpoints.most_common(15),
        'dns': dns_queries[:50],
        'http': http_lines[:20],
        'payload_strings': payload_strings[:60],
        'http_objects': http_objects,
        'payload_bytes': payload_bytes,
        'credentials': credentials[:30],
        'flags': flags_in_traffic,
        'protocols': dict(protocols.most_common(15)),
        'suspicious_dns': suspicious_dns[:10],
    }


class PcapAnalyzer(Analyzer):
    name = 'pcap'

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type in {'pcap', 'pcapng'} or target.suffix.lower() in {'.pcap', '.pcapng', '.cap'}

    def run(self, target: Path, report: ScanReport) -> None:
        try:
            parsed = parse_pcap(target, collect_http_objects=True)
        except Exception as exc:
            report.add('network', 'PCAP parse error', error=str(exc))
            return

        report.add('network', 'Capture parsed',
                   packets=parsed['packets'],
                   top_endpoints=parsed['endpoints'],
                   protocols=parsed.get('protocols', {}),
                   dns_sample=parsed['dns'][:10],
                   http_sample=parsed['http'][:5],
                   pcapng=parsed['pcapng'])

        # Flags in traffic
        if parsed.get('flags'):
            report.add('network', 'FLAG STRINGS IN PACKET PAYLOADS', severity='high',
                       flags=list(set(parsed['flags']))[:10])

        # Credentials
        if parsed.get('credentials'):
            report.add('network', 'Credentials/auth tokens in cleartext traffic', severity='high',
                       credentials=parsed['credentials'][:10])

        # DNS tunneling
        if parsed.get('suspicious_dns'):
            report.add('network', 'Possible DNS tunneling detected', severity='high',
                       suspicious_domains=parsed['suspicious_dns'][:5],
                       hint='Decode subdomain labels — they may be base64/hex encoded data')

        # HTTP objects
        if parsed.get('http_objects'):
            report.add('network', 'HTTP objects in capture', severity='medium',
                       objects=[{'ext': o['extension'], 'size': len(o['body'])}
                                for o in parsed['http_objects'][:10]])

        # Encoded data in payloads
        payload_text = '\n'.join(parsed['payload_strings']).encode()
        encoded = detect_encoded_blobs(payload_text, limit=10)
        if encoded['base64'] or encoded['hex']:
            report.add('network', 'Encoded material in packet payloads', severity='medium',
                       base64=encoded['base64'][:5], hex=encoded['hex'][:5])

        # Suspicious port combinations
        endpoints_list = [ep for ep, _ in parsed['endpoints']]
        ctf_ports = ['1337', '31337', '4444', '9999', '1234']
        for s in parsed['http']:
            for port in ctf_ports:
                if f':{port}' in s:
                    report.add('network', f'CTF-typical port {port} in HTTP traffic', severity='medium',
                               line=s[:100])

        # tshark enrichment
        tshark = run_tool([
            'tshark', '-r', str(target), '-T', 'fields',
            '-e', 'frame.number', '-e', 'ip.src', '-e', 'ip.dst',
            '-e', 'dns.qry.name', '-e', 'http.host', '-e', 'http.request.uri',
            '-e', 'ftp.request.command', '-e', 'ftp.request.arg',
            '-e', 'smtp.req.parameter',
        ], timeout=30)
        if tshark['ok'] and tshark['stdout']:
            report.add('network', 'tshark enrichment', preview=tshark['stdout'].splitlines()[:30])

        # Follow-up tool suggestions
        report.add('network', 'PCAP analysis tools', severity='info',
                   tools=[
                       'tshark -r <file> -Y "http" -T fields -e http.request.uri',
                       'tshark -r <file> -Y "dns" -T fields -e dns.qry.name',
                       'tshark -r <file> -Y "ftp" -T fields -e ftp.request.command -e ftp.request.arg',
                       'tshark -r <file> --export-objects http,./http_objects',
                       'networkx tool: specter extract pcap-all -o ./out <file>',
                       'strings <file> | grep -i flag',
                       'wireshark -r <file>',
                   ])
