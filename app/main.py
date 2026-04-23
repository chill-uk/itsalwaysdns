import json
import os
import random
import socket
import socketserver
import struct
import threading
import time
import ipaddress
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse


def detect_system_dns(resolv_conf="/etc/resolv.conf"):
    try:
        with open(resolv_conf, "r", encoding="utf-8") as file:
            for raw_line in file:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    socket.inet_aton(parts[1])
                    return parts[1]
    except (OSError, ValueError):
        return None

    return None


DNS_PORT = int(os.getenv("DNS_PORT", "53"))
HTTP_PORT = int(os.getenv("HTTP_PORT", "8080"))
UPSTREAM_DNS = os.getenv("UPSTREAM_DNS") or detect_system_dns() or "1.1.1.1"
UPSTREAM_PORT = int(os.getenv("UPSTREAM_PORT", "53"))
DEFAULT_TTL = int(os.getenv("DEFAULT_TTL", "10"))
RULES_FILE = os.getenv("RULES_FILE")
BIND_HOST = "0.0.0.0"
APP_DIR = os.path.dirname(os.path.abspath(__file__))
OPENAPI_PATH = os.path.join(APP_DIR, "openapi.json")

FAILURE_RESPONSES = {"servfail", "nxdomain", "timeout"}
SWAGGER_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>It's Always DNS API</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
  <style>
    body { margin: 0; background: #ffffff; }
    .swagger-ui .topbar { display: none; }
  </style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.onload = () => {
      window.ui = SwaggerUIBundle({
        url: "/openapi.json",
        dom_id: "#swagger-ui"
      });
    };
  </script>
</body>
</html>
"""


class RuleStore:
    def __init__(self, rules_file=None):
        self._rules = {}
        self._lock = threading.RLock()
        self._rules_file = rules_file
        if self._rules_file:
            self.load()

    @staticmethod
    def normalize_domain(domain):
        return domain.strip().strip(".").lower()

    def list(self):
        with self._lock:
            return deepcopy(self._rules)

    def count(self):
        with self._lock:
            return len(self._rules)

    def get(self, domain):
        with self._lock:
            rule = self._rules.get(self.normalize_domain(domain))
            return deepcopy(rule) if rule else None

    def find(self, domain, client_ip):
        domain = self.normalize_domain(domain)
        with self._lock:
            candidates = self._domain_candidates(domain)

            for domain_name, domain_rule in candidates:
                client_rule = domain_rule.get("clients", {}).get(client_ip)
                if client_rule and client_rule.get("enabled", True):
                    return domain_name, dict(client_rule.get("config", {})), "client"

            client_addr = ipaddress.ip_address(client_ip)
            for domain_name, domain_rule in candidates:
                cidr_match = self._find_cidr_client_rule(domain_rule, client_addr)
                if cidr_match:
                    cidr, client_rule = cidr_match
                    return domain_name, dict(client_rule.get("config", {})), f"client:{cidr}"

            for domain_name, domain_rule in candidates:
                default_rule = domain_rule.get("default")
                if default_rule and default_rule.get("enabled", True):
                    return domain_name, dict(default_rule.get("config", {})), "default"

            return None

    def _domain_candidates(self, domain):
        candidates = []
        if domain in self._rules:
            candidates.append((domain, self._rules[domain]))

        labels = domain.split(".")
        for index in range(1, len(labels)):
            wildcard = "*." + ".".join(labels[index:])
            if wildcard in self._rules:
                candidates.append((wildcard, self._rules[wildcard]))

        return candidates

    def _find_cidr_client_rule(self, domain_rule, client_addr):
        matches = []
        for client_key, client_rule in domain_rule.get("clients", {}).items():
            if "/" not in client_key or not client_rule.get("enabled", True):
                continue

            network = ipaddress.ip_network(client_key, strict=False)
            if client_addr in network:
                matches.append((network.prefixlen, client_key, client_rule))

        if not matches:
            return None

        _, client_key, client_rule = max(matches, key=lambda item: item[0])
        return client_key, client_rule

    def create(self, payload):
        domain_rules = self._parse_create_payload(payload)

        with self._lock:
            existing = sorted(domain for domain in domain_rules if domain in self._rules)
            if existing:
                raise KeyError(f"rule already exists for: {', '.join(existing)}")
            self._rules.update(domain_rules)
            self._save_locked()

        return deepcopy(domain_rules)

    def replace(self, domain, rule):
        domain = self.normalize_domain(domain)
        if not domain:
            raise ValueError("domain is required")

        clean = self._normalize_domain_rule(rule)
        with self._lock:
            self._rules[domain] = clean
            self._save_locked()
        return {domain: deepcopy(clean)}

    def patch(self, domain, patch):
        domain = self.normalize_domain(domain)
        if not isinstance(patch, dict):
            raise ValueError("patch payload must be an object")

        with self._lock:
            existing = self._rules.get(domain)
            if not existing:
                return None

            merged = self._merge_dicts(deepcopy(existing), patch)
            clean = self._normalize_domain_rule(merged)
            self._rules[domain] = clean
            self._save_locked()
            return {domain: deepcopy(clean)}

    def _parse_create_payload(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("rule payload must be an object")

        if "domain" in payload or "rule" in payload:
            domain = self.normalize_domain(str(payload.get("domain", "")))
            if not domain:
                raise ValueError("domain is required")
            return {domain: self._normalize_domain_rule(payload.get("rule"))}

        return self._parse_rule_payload(payload)

    def _merge_dicts(self, base, patch):
        for key, value in patch.items():
            if isinstance(value, dict) and isinstance(base.get(key), dict):
                base[key] = self._merge_dicts(base[key], value)
            else:
                base[key] = value
        return base

    def _parse_rule_payload(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("rule payload must be an object")

        normalized = {}
        for domain, domain_rule in payload.items():
            clean_domain = self.normalize_domain(str(domain))
            if not clean_domain:
                raise ValueError("domain is required")
            normalized[clean_domain] = self._normalize_domain_rule(domain_rule)

        if not normalized:
            raise ValueError("rule payload must include at least one domain")

        return normalized

    def _normalize_domain_rule(self, value):
        if not isinstance(value, dict):
            raise ValueError("domain rule must be an object")

        clean = {
            "default": None,
            "clients": {},
        }

        if value.get("default") is not None:
            clean["default"] = self._normalize_rule_entry(value["default"])

        for client_key, client_rule in value.get("clients", {}).items():
            clean_key = self._normalize_client_key(str(client_key))
            clean["clients"][clean_key] = self._normalize_rule_entry(client_rule)

        if clean["default"] is None and not clean["clients"]:
            raise ValueError("domain rule requires default or clients")

        return clean

    def _normalize_client_key(self, client_key):
        client_key = client_key.strip()
        if "/" in client_key:
            return str(ipaddress.ip_network(client_key, strict=False))
        socket.inet_aton(client_key)
        return client_key

    def _normalize_rule_entry(self, value):
        if not isinstance(value, dict):
            raise ValueError("rule entry must be an object")

        config = value.get("config", value)
        return {
            "enabled": bool(value.get("enabled", True)),
            "config": self._normalize_config(config),
        }

    def _normalize_config(self, config):
        if not isinstance(config, dict):
            raise ValueError("config must be an object")

        clean = {
            "ttl": int(config.get("ttl", DEFAULT_TTL)),
        }

        if "ip" in config and config["ip"] is not None:
            socket.inet_aton(str(config["ip"]))
            clean["ip"] = str(config["ip"])

        if "delay_ms" in config and config["delay_ms"] is not None:
            clean["delay_ms"] = max(0, int(config["delay_ms"]))

        if "jitter_ms" in config and config["jitter_ms"] is not None:
            clean["jitter_ms"] = max(0, int(config["jitter_ms"]))

        if "failure_rate" in config and config["failure_rate"] is not None:
            failure_rate = float(config["failure_rate"])
            if failure_rate < 0 or failure_rate > 1:
                raise ValueError("failure_rate must be between 0 and 1")
            clean["failure_rate"] = failure_rate
            failure_response = str(config.get("failure_response", "servfail")).lower()
            if failure_response not in FAILURE_RESPONSES:
                raise ValueError(f"failure_response must be one of: {', '.join(sorted(FAILURE_RESPONSES))}")
            clean["failure_response"] = failure_response

        return clean

    def delete(self, domain):
        with self._lock:
            deleted = self._rules.pop(self.normalize_domain(domain), None) is not None
            if deleted:
                self._save_locked()
            return deleted

    def delete_default(self, domain):
        with self._lock:
            rule = self._rules.get(self.normalize_domain(domain))
            if not rule or rule.get("default") is None:
                return False
            rule["default"] = None
            self._delete_if_empty(domain)
            self._save_locked()
            return True

    def delete_client(self, domain, client_ip):
        with self._lock:
            rule = self._rules.get(self.normalize_domain(domain))
            if not rule or client_ip not in rule.get("clients", {}):
                return False
            del rule["clients"][client_ip]
            self._delete_if_empty(domain)
            self._save_locked()
            return True

    def _delete_if_empty(self, domain):
        domain = self.normalize_domain(domain)
        rule = self._rules.get(domain)
        if rule and rule.get("default") is None and not rule.get("clients", {}):
            del self._rules[domain]

    def reset(self):
        with self._lock:
            self._rules.clear()
            self._save_locked()

    def load(self):
        with self._lock:
            if not self._rules_file or not os.path.exists(self._rules_file):
                return

            with open(self._rules_file, "r", encoding="utf-8") as file:
                payload = json.load(file)
            self._rules = self._parse_rule_payload(payload)

    def _save_locked(self):
        if not self._rules_file:
            return

        directory = os.path.dirname(os.path.abspath(self._rules_file))
        os.makedirs(directory, exist_ok=True)
        tmp_path = f"{self._rules_file}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as file:
            json.dump(self._rules, file, indent=2, sort_keys=True)
            file.write("\n")
        os.replace(tmp_path, self._rules_file)


rules = RuleStore(RULES_FILE)


def parse_question(packet):
    labels = []
    offset = 12

    while True:
        if offset >= len(packet):
            raise ValueError("invalid DNS question")
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("compressed question names are not supported")
        labels.append(packet[offset : offset + length].decode("ascii"))
        offset += length

    if offset + 4 > len(packet):
        raise ValueError("invalid DNS question")

    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    question_end = offset + 4
    return ".".join(labels).lower(), qtype, qclass, question_end


def forward_dns(packet):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.settimeout(5)
        upstream.sendto(packet, (UPSTREAM_DNS, UPSTREAM_PORT))
        response, _ = upstream.recvfrom(4096)
        return response


def response_header(packet, rcode, answer_count):
    request_id = packet[:2]
    request_flags = struct.unpack("!H", packet[2:4])[0]
    recursion_desired = request_flags & 0x0100
    flags = 0x8000 | recursion_desired | 0x0080 | rcode
    return request_id + struct.pack("!HHHHH", flags, 1, answer_count, 0, 0)


def fixed_a_response(packet, question_end, ip, ttl):
    question = packet[12:question_end]
    answer = b"\xc0\x0c"
    answer += struct.pack("!HHIH", 1, 1, ttl, 4)
    answer += socket.inet_aton(ip)
    return response_header(packet, 0, 1) + question + answer


def error_response(packet, question_end, rcode):
    return response_header(packet, rcode, 0) + packet[12:question_end]


def skip_dns_name(packet, offset):
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            return offset
        if length & 0xC0:
            return offset + 1
        offset += length


def rewrite_ttl(packet, ttl):
    data = bytearray(packet)
    qdcount, ancount = struct.unpack("!HH", packet[4:8])
    offset = 12

    for _ in range(qdcount):
        offset = skip_dns_name(packet, offset) + 4

    for _ in range(ancount):
        offset = skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        data[offset + 4 : offset + 8] = struct.pack("!I", ttl)
        rdlength = struct.unpack("!H", packet[offset + 8 : offset + 10])[0]
        offset += 10 + rdlength

    return bytes(data)


def failure_response(packet, question_end, response_name):
    if response_name == "timeout":
        return None
    if response_name == "nxdomain":
        return error_response(packet, question_end, 3)
    return error_response(packet, question_end, 2)


def apply_config(packet, domain, qtype, qclass, question_end, config, match_info):
    ttl = config.get("ttl", DEFAULT_TTL)
    print(f"DNS {domain} matched={match_info} config={config}")

    if random.random() < config.get("failure_rate", 0):
        return failure_response(packet, question_end, config.get("failure_response", "servfail"))

    delay_ms = config.get("delay_ms", 0)
    jitter_ms = config.get("jitter_ms", 0)
    if delay_ms or jitter_ms:
        time.sleep((delay_ms + random.randint(0, jitter_ms)) / 1000)

    if "ip" in config and qtype == 1 and qclass == 1:
        return fixed_a_response(packet, question_end, config["ip"], ttl)

    return rewrite_ttl(forward_dns(packet), ttl)


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, socket_out = self.request
        try:
            domain, qtype, qclass, question_end = parse_question(packet)
            match = rules.find(domain, self.client_address[0])
            if match:
                matched_domain, config, source = match
                response = apply_config(
                    packet,
                    domain,
                    qtype,
                    qclass,
                    question_end,
                    config,
                    f"{source}:{matched_domain}",
                )
            else:
                print(f"DNS {domain} mode=upstream")
                response = forward_dns(packet)
            if response is not None:
                socket_out.sendto(response, self.client_address)
        except Exception as exc:
            print(f"DNS error from {self.client_address}: {exc}")
            try:
                _, _, _, question_end = parse_question(packet)
                socket_out.sendto(error_response(packet, question_end, 2), self.client_address)
            except Exception:
                pass


class ThreadingUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class APIHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, body):
        data = json.dumps(body, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, status, body):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, status, path, content_type):
        with open(path, "rb") as file:
            data = file.read()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def _path_parts(self):
        path = urlparse(self.path).path.strip("/")
        if not path:
            return []
        return [unquote(part) for part in path.split("/")]

    def do_GET(self):
        parts = self._path_parts()
        if parts == ["docs"]:
            self._send_html(200, SWAGGER_HTML)
            return

        if parts == ["openapi.json"]:
            self._send_file(200, OPENAPI_PATH, "application/json")
            return

        if parts in (["health"], ["status"]):
            self._send_json(
                200,
                {
                    "ok": True,
                    "dns_port": DNS_PORT,
                    "http_port": HTTP_PORT,
                    "upstream_dns": UPSTREAM_DNS,
                    "upstream_port": UPSTREAM_PORT,
                    "default_ttl": DEFAULT_TTL,
                    "rules": rules.count(),
                    "rules_file": RULES_FILE,
                    "persistence": bool(RULES_FILE),
                },
            )
            return

        if parts == ["rules"]:
            self._send_json(200, {"rules": rules.list()})
            return

        if len(parts) == 2 and parts[0] == "rules":
            rule = rules.get(parts[1])
            if rule is None:
                self._send_json(404, {"error": "rule not found"})
                return
            self._send_json(200, {RuleStore.normalize_domain(parts[1]): rule})
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        parts = self._path_parts()
        if parts == ["rules"]:
            try:
                rule = rules.create(self._read_json())
                self._send_json(201, rule)
            except KeyError as exc:
                self._send_json(409, {"error": str(exc).strip("'")})
            except (ValueError, OSError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if parts == ["reset"]:
            rules.reset()
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "not found"})

    def do_PUT(self):
        parts = self._path_parts()
        if len(parts) == 2 and parts[0] == "rules":
            try:
                rule = rules.replace(parts[1], self._read_json())
                self._send_json(200, rule)
            except (ValueError, OSError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
            return

        self._send_json(404, {"error": "not found"})

    def do_PATCH(self):
        parts = self._path_parts()
        if len(parts) == 2 and parts[0] == "rules":
            try:
                rule = rules.patch(parts[1], self._read_json())
                if rule is None:
                    self._send_json(404, {"error": "rule not found"})
                    return
                self._send_json(200, rule)
            except (ValueError, OSError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
            return

        self._send_json(404, {"error": "not found"})

    def do_DELETE(self):
        parts = self._path_parts()
        if len(parts) == 2 and parts[0] == "rules":
            deleted = rules.delete(parts[1])
            self._send_json(200 if deleted else 404, {"deleted": deleted})
            return

        if len(parts) == 3 and parts[0] == "rules" and parts[2] == "default":
            deleted = rules.delete_default(parts[1])
            self._send_json(200 if deleted else 404, {"deleted": deleted})
            return

        if len(parts) == 4 and parts[0] == "rules" and parts[2] == "clients":
            deleted = rules.delete_client(parts[1], parts[3])
            self._send_json(200 if deleted else 404, {"deleted": deleted})
            return

        self._send_json(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        print(f"HTTP {self.address_string()} {fmt % args}")


def run_dns_server():
    server = ThreadingUDPServer((BIND_HOST, DNS_PORT), DNSHandler)
    print(f"DNS listening on {BIND_HOST}:{DNS_PORT}, upstream {UPSTREAM_DNS}:{UPSTREAM_PORT}")
    server.serve_forever()


def run_http_server():
    server = ThreadingHTTPServer((BIND_HOST, HTTP_PORT), APIHandler)
    print(f"HTTP API listening on http://{BIND_HOST}:{HTTP_PORT}")
    server.serve_forever()


def main():
    dns_thread = threading.Thread(target=run_dns_server, daemon=True)
    dns_thread.start()
    run_http_server()


if __name__ == "__main__":
    main()
