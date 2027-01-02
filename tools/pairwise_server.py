#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.request
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.compile_config import ROOT, compile_config
from tools.mcp_dispatch import BackendResponse, DispatchError, MCPDispatcher, TrustedIdentity
from tools.mcp_recovery import MCPRecoveryMediator


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HTTPUpstream:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.opener = urllib.request.build_opener(NoRedirect)

    def execute(self, service, path, body, headers, timeout_seconds):
        allowed_path = path.startswith("/internal/") or path == "/api/udp/v1/objects/related-search"
        if service != "ouf-udp-object-resolution" or not allowed_path:
            raise RuntimeError("pairwise upstream is not the governed UDP binding")
        request = urllib.request.Request(self.base_url + path, data=body, headers=headers, method="POST")
        try:
            response = self.opener.open(request, timeout=timeout_seconds)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            result = BackendResponse(response.status, b"", dict(response.headers.items()))
            try:
                payload = response.read()
            except (HTTPException, OSError):
                if result.temporary:
                    return result
                raise
            return BackendResponse(result.status, payload, result.headers)

    def recover(self, service, path, headers, timeout_seconds):
        if service != "ouf-udp-object-resolution" or not path.startswith("/internal/v1/attempt-outcomes/"):
            raise RuntimeError("pairwise recovery upstream is not the governed UDP binding")
        request = urllib.request.Request(self.base_url + path, headers=headers, method="GET")
        try:
            response = self.opener.open(request, timeout=timeout_seconds)
        except urllib.error.HTTPError as error:
            response = error
        except urllib.error.URLError:
            return BackendResponse(503, b"", {})
        with response:
            status, fields = response.status, dict(response.headers.items())
            # Only a 200 can contain authoritative evidence. Never wait for an error body.
            return BackendResponse(status, response.read(65537) if status == 200 else b"", fields)


def handler(dispatcher, recovery, expected_token, service_identity="ouf-mcp-server"):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/health/ready":
                self.send_response(204); self.end_headers(); return
            self.send_error(404)

        def do_POST(self):
            if self.path not in ("/internal/capabilities/v1/execute/urban.object.related_search", "/internal/capabilities/v1/recovery"):
                self.send_error(404); return
            if self.headers.get("Authorization") != f"Bearer {expected_token}":
                self._problem(DispatchError(401, "INVALID_SERVICE_IDENTITY", "workload token rejected")); return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= 1048576:
                    raise ValueError("request length")
            except ValueError:
                self._problem(DispatchError(400, "INVALID_REQUEST_LENGTH", "bounded request length required")); return
            body = self.rfile.read(min(length, 1048577))
            # Loopback-only CI fixture, not a credential verifier or runtime grant.
            is_recovery = self.path == "/internal/capabilities/v1/recovery"
            actor_type = "AI_AGENT" if is_recovery else "HUMAN"
            identity = TrustedIdentity(
                service_identity, "agent-1", "tenant-1", actor_type, "authn-1", "decision-1",
                frozenset({"urban.object.related_search", "mcp.attempt.recover"}),
            )
            try:
                if is_recovery:
                    response = recovery.recover(body, dict(self.headers.items()), identity)
                else:
                    response = dispatcher.dispatch(body, dict(self.headers.items()), identity)
            except DispatchError as error:
                self._problem(error); return
            self.send_response(response.status)
            for name, value in response.headers.items(): self.send_header(name, value)
            self.end_headers(); self.wfile.write(response.body)

        def _problem(self, error):
            payload = json.dumps(error.problem(), separators=(",", ":")).encode()
            self.send_response(error.status); self.send_header("Content-Type", "application/problem+json")
            if error.retry_after is not None:
                self.send_header("Retry-After", str(error.retry_after))
            self.end_headers(); self.wfile.write(payload)

        def log_message(self, *_): pass
    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1:0")
    args = parser.parse_args()
    token = os.environ.get("PAIRWISE_WORKLOAD_TOKEN")
    udp_url = os.environ.get("PAIRWISE_UDP_URL")
    if not token or not udp_url: raise SystemExit("PAIRWISE_WORKLOAD_TOKEN and PAIRWISE_UDP_URL are required")
    service_identity = os.environ.get("PAIRWISE_MCP_SERVICE_IDENTITY", "ouf-mcp-server")
    if not service_identity.strip(): raise SystemExit("PAIRWISE_MCP_SERVICE_IDENTITY must be nonempty")
    host, port = args.listen.rsplit(":", 1)
    if not ipaddress.ip_address(host).is_loopback: raise SystemExit("pairwise fixture must bind loopback")
    destination = urlparse(udp_url)
    if destination.scheme not in {"http", "https"} or not destination.hostname or not ipaddress.ip_address(destination.hostname).is_loopback:
        raise SystemExit("pairwise fixture upstream must be loopback")
    compiled = compile_config(ROOT / "ouf-config")
    upstream = HTTPUpstream(udp_url)
    dispatcher = MCPDispatcher(compiled, upstream, service_identity=service_identity)
    recovery = MCPRecoveryMediator(compiled, upstream, service_identity=service_identity)
    server = ThreadingHTTPServer((host, int(port)), handler(dispatcher, recovery, token, service_identity))
    print(server.server_address[1], flush=True)
    server.serve_forever()


if __name__ == "__main__": main()
