"""Gateway client and idempotent import for the replicated work journal."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from .cluster_client import DirectRequests, snapshot_endpoint

MAX_BODY = 16 * 1024 * 1024


class JournalUnavailable(RuntimeError):
    def __init__(self, status=503, message="Нет кворума журнала. Повторите запрос с тем же ключом."):
        self.status = status
        super().__init__(message)


class JournalGateway:
    def __init__(self, origins, token, ca_file=None):
        self.origins = [snapshot_endpoint(origin.strip()).removesuffix("/api/state") for origin in origins]
        if not 1 <= len(self.origins) <= 2 or len(set(self.origins)) != len(self.origins):
            raise ValueError("Configure one or two distinct journal gateway origins")
        if not 32 <= len(token) <= 256 or any(not 33 <= ord(character) <= 126 for character in token):
            raise ValueError("Set NETPULSE_CLUSTER_JOURNAL_TOKEN to a 32–256 character token")
        self.token = token
        self.context = ssl.create_default_context(cafile=ca_file)

    @classmethod
    def from_env(cls):
        origins = os.environ.get("NETPULSE_JOURNAL_GATEWAYS")
        if origins is None:
            return None
        return cls(origins.split(","), os.environ.get("NETPULSE_CLUSTER_JOURNAL_TOKEN", ""),
                   os.environ.get("NETPULSE_CLUSTER_CA"))

    def request(self, path="", *, data=None, params=None):
        endpoint = "/api/journal" + path
        if params:
            endpoint += "?" + urlencode({key: value for key, value in params.items() if value is not None})
        headers = {"Authorization": "Bearer " + self.token}
        payload = None
        if data is not None:
            payload = json.dumps(data, ensure_ascii=False).encode()
            headers["Content-Type"] = "application/json"
        opener = build_opener(ProxyHandler({}), DirectRequests(), HTTPSHandler(context=self.context))
        for origin in self.origins:
            try:
                with opener.open(Request(origin + endpoint, data=payload, headers=headers), timeout=9) as result:
                    body = result.read(MAX_BODY + 1)
                    if result.status == 200 and len(body) <= MAX_BODY:
                        parsed = json.loads(body)
                        if isinstance(parsed, dict):
                            return parsed
            except HTTPError as error:
                status = error.code
                error.close()
                if status == 409:
                    raise JournalUnavailable(status, "Ключ запроса уже использован с другими данными.") from None
                if status in (400, 401, 403, 404, 422):
                    raise JournalUnavailable(status, "Шлюз отклонил запрос к журналу.") from None
            except (OSError, ValueError, http.client.HTTPException):
                continue
        raise JournalUnavailable()

    def add(self, *, text, source, host, user_name, minutes, request_id=None, timestamp=None):
        data = {"text": text, "source": source, "host": host, "user_name": user_name,
                "minutes": minutes, "request_id": request_id or uuid4().hex}
        if timestamp is not None:
            data["timestamp"] = timestamp
        return self.request(data=data)

    def list(self, limit=150, source=None, q=None, host=None, hours=None):
        result = self.request(params={"limit": limit, "source": source, "q": q, "host": host, "hours": hours})
        if not isinstance(result.get("entries"), list):
            raise JournalUnavailable()
        return result["entries"]

    def report(self, days):
        return self.request("/report", params={"days": days})

    def delete(self, entry_id):
        return self.request("/delete", data={"id": entry_id})


def _to_utc(timestamp):
    """Привести ISO-метку к UTC. Исторические наивные метки (_now_iso())
    трактуем как UTC, чтобы результат не зависел от TZ хоста импорта."""
    parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def import_journal(gateway, database, source_id):
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,48}", source_id):
        raise ValueError("source-id must be 8–48 letters, digits, hyphens or underscores")
    total = 0
    connection = sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        for entry in connection.execute("""SELECT j.id,j.timestamp,j.source,j.text,j.minutes,
                COALESCE(j.user_name,''),COALESCE(h.name,'')
                FROM journal j LEFT JOIN hosts h ON h.id=j.host_id ORDER BY j.id"""):
            entry_id, timestamp, source, text, minutes, user, host = entry
            stamp = _to_utc(timestamp)
            result = gateway.add(request_id=f"import-{source_id}-{entry_id}",
                                 text=text, source=source or "manual", host=host, user_name=user,
                                 minutes=minutes or 0, timestamp=stamp.isoformat(timespec="microseconds").replace("+00:00", "Z"))
            if not result.get("ok"):
                raise JournalUnavailable()
            total += 1
    finally:
        connection.close()
    return total


def main():
    parser = argparse.ArgumentParser(description="Import a stopped NetPulse SQLite journal")
    parser.add_argument("database")
    parser.add_argument("--source-id", required=True, help="stable unique identifier of the source database")
    args = parser.parse_args()
    try:
        gateway = JournalGateway.from_env()
        if gateway is None:
            raise ValueError("Configure NETPULSE_JOURNAL_GATEWAYS before importing")
        total = import_journal(gateway, args.database, args.source_id)
    except (JournalUnavailable, OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"{error}\n")
    print(f"Confirmed {total} historical journal entries")


if __name__ == "__main__":
    main()
