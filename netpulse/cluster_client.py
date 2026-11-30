"""Read a fresh NetPulse snapshot through one of two cluster gateways."""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import ssl
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

MAX_BODY = 512 * 1024


class ClusterUnavailable(RuntimeError):
    pass


class DirectRequests(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def snapshot_endpoint(origin):
    parsed = urlsplit(origin)
    if (not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
        raise ValueError("Specify gateway origins without credentials, paths or parameters")
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = False
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ValueError("Gateway origins require HTTPS or literal loopback HTTP")
    return parsed._replace(path="/api/state").geturl()


def read_snapshot(origins, token, ca_file=None):
    endpoints = [snapshot_endpoint(origin.strip()) for origin in origins]
    if not 1 <= len(endpoints) <= 2 or len(set(endpoints)) != len(endpoints):
        raise ValueError("Configure one or two distinct gateway origins")
    if not 32 <= len(token) <= 256 or any(not 33 <= ord(c) <= 126 for c in token):
        raise ValueError("Set NETPULSE_CLUSTER_CLIENT_TOKEN to a 32–256 character token")
    tls = ssl.create_default_context(cafile=ca_file)
    opener = build_opener(ProxyHandler({}), DirectRequests(), HTTPSHandler(context=tls))
    for url in endpoints:
        request = Request(url, headers={"Authorization": "Bearer " + token})
        try:
            with opener.open(request, timeout=2) as response:
                body = response.read(MAX_BODY + 1)
                if len(body) <= MAX_BODY and response.status == 200:
                    snapshot = json.loads(body)
                    stamp = snapshot.get("ts") if isinstance(snapshot, dict) else None
                    # Небольшая отрицательная дельта допустима как погрешность часов,
                    # но метка «из будущего» на 10 с не должна считаться свежей.
                    if type(stamp) in (int, float) and -2 <= time.time() - stamp <= 10:
                        return snapshot
        except HTTPError as error:
            status = error.code
            error.close()
            if status in (401, 403):
                raise ClusterUnavailable(f"Gateway rejected the request (HTTP {status})") from None
            # 429 и 5xx — временная проблема конкретного шлюза: пробуем следующий.
        except (OSError, ValueError, http.client.HTTPException):
            continue
    raise ClusterUnavailable("No gateway returned a fresh snapshot")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", nargs="+", help="primary and optional standby HTTPS origins")
    args = parser.parse_args()
    try:
        snapshot = read_snapshot(args.gateway, os.environ.get("NETPULSE_CLUSTER_CLIENT_TOKEN", ""),
                                 os.environ.get("NETPULSE_CLUSTER_CA"))
    except (ValueError, ClusterUnavailable, OSError) as error:
        parser.exit(1, f"{error}\n")
    json.dump(snapshot, sys.stdout, ensure_ascii=True)
    print()


if __name__ == "__main__":
    main()
