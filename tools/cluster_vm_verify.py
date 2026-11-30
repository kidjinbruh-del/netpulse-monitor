"""Validate quorum and the real Rust journal API on three QEMU guests."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from types import SimpleNamespace
from netpulse.cluster_journal import JournalGateway
from netpulse.journal import WorkJournal


WORK = Path(os.environ["NP_VM_WORK"])
RESULTS = Path(os.environ["NP_VM_RESULTS"])
ORIGINS = [f"https://192.0.2.1{n}:4001" for n in range(1, 4)]
PASSWORD = "ci-journal-local-only"
BASIC = "Basic " + base64.b64encode(f"lab:{PASSWORD}".encode()).decode()
TOKEN = "ci-journal-concurrency-token-123456"
CONTEXT = ssl.create_default_context(cafile=str(WORK / "ca.pem"))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(base, path, data=None, *, auth=BASIC):
    headers = {"Authorization": auth}
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=CONTEXT), NoRedirect())
    try:
        with opener.open(Request(base + path, data=body, headers=headers), timeout=9) as response:
            raw = response.read()
            return response.status, json.loads(raw) if response.headers.get_content_type() == "application/json" and raw else {}
    except HTTPError as error:
        with error:
            return error.code, {}


def wait(f, label, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            result = f()
            if result:
                return result
        except (OSError, ValueError):
            pass
        time.sleep(.15)
    raise AssertionError(f"did not reach {label}")


def start_guest(number, logs):
    serial = (RESULTS / f"vm-{number}.log").open("ab")
    logs.append(serial)
    # The guest owns its kernel, network interface and persistent block image.
    proc = subprocess.Popen([
        "qemu-system-x86_64", "-machine", "accel=kvm:tcg", "-m", "320", "-smp", "1",
        "-no-reboot", "-nographic", "-monitor", "none",
        "-kernel", os.environ["NP_VM_KERNEL"], "-initrd", str(WORK / "guest.cpio.gz"),
        "-append", f"console=ttyS0 quiet panic=1 node={number} init=/init",
        "-netdev", f"tap,id=net0,ifname=np-raft-vm{number},script=no,downscript=no",
        "-device", f"virtio-net-pci,netdev=net0,mac=52:54:00:12:34:{number:02}",
        "-drive", f"file={WORK}/vm-{number}.img,if=virtio,format=raw",
    ], stdout=serial, stderr=subprocess.STDOUT)
    (WORK / f"vm-{number}.pid").write_text(str(proc.pid), encoding="ascii")
    return proc


def leader(voters):
    reports = []
    for index in voters:
        try:
            _, view = request(ORIGINS[index], "/nodes?ver=2&timeout=300ms")
        except OSError:
            continue
        nodes = view.get("nodes", [])
        leaders = [node["api_addr"].rstrip("/") for node in nodes
                   if node.get("leader") and node.get("voter")]
        if len(leaders) == 1 and len([node for node in nodes if node.get("voter")]) == 3:
            reports.append(leaders[0])
    if len(reports) >= 2 and len(set(reports)) == 1:
        return ORIGINS.index(reports[0])
    return None


def elected(voters):
    result = leader(voters)
    return (result,) if result is not None else None


def isolate(index):
    tap = f"np-raft-vm{index + 1}"
    name = os.environ["NP_VM_RULE_TABLE"]
    for direction in ("iifname", "oifname"):
        subprocess.run(["nft","add","rule","bridge",name,"forward",direction,tap,"drop"], check=True)


def heal():
    subprocess.run(["nft","flush","chain","bridge",os.environ["NP_VM_RULE_TABLE"],"forward"], check=True)


def main():
    guests, logs = [], []
    gateway = None
    retained = {}
    evidence = {}
    try:
        for i in range(1, 4):
            guests.append(start_guest(i, logs))
        first = wait(lambda: elected(range(3)), "initial three-guest election", seconds=110)[0]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        local = f"http://127.0.0.1:{port}"
        gateway_log = (RESULTS / "gateway.log").open("wb")
        logs.append(gateway_log)
        gateway = subprocess.Popen([os.environ["NP_VM_GATEWAY"]], env={
            **os.environ, "NETPULSE_CLUSTER_BIND": f"127.0.0.1:{port}",
            "NETPULSE_CLUSTER_PRIMARY": "http://127.0.0.1:1",
            "NETPULSE_CLUSTER_STANDBY": "http://127.0.0.1:2",
            "NETPULSE_CLUSTER_PRIMARY_TOKEN": "local-ci", "NETPULSE_CLUSTER_STANDBY_TOKEN": "local-ci",
            "NETPULSE_CLUSTER_CLIENT_TOKEN": "ci-read-telemetry-token-not-for-journal",
            "NETPULSE_CLUSTER_JOURNAL_NODES": ",".join(ORIGINS),
            "NETPULSE_CLUSTER_JOURNAL_VOTERS": "vm1,vm2,vm3",
            "NETPULSE_CLUSTER_JOURNAL_USER": "lab",
            "NETPULSE_CLUSTER_JOURNAL_PASSWORD": PASSWORD,
            "NETPULSE_CLUSTER_JOURNAL_TOKEN": TOKEN,
            "NETPULSE_CLUSTER_CA": str(WORK / "ca.pem"),
        }, stdout=gateway_log, stderr=subprocess.STDOUT)

        def api(path="/api/journal", data=None):
            return request(local, path, data, auth=f"Bearer {TOKEN}")

        def append(tag):
            key = "netpulse-ci-write-" + tag
            status, payload = api(data={"request_id": key, "text": tag, "minutes": 2})
            if status != 200:
                return None
            old = retained.setdefault(tag, payload["id"])
            assert old == payload["id"], (tag, old, payload)
            return payload["id"]

        def snapshot():
            status, response = api()
            return {row["text"]: row["id"] for row in response["entries"]} if status == 200 else {}

        wait(lambda: append("initial"), "first replicated write")
        journal = WorkJournal(SimpleNamespace())
        journal.gateway = JournalGateway([local], TOKEN)
        app_write = journal.add("netpulse-work-journal", host="lab-machine", request_id="netpulse-workflow-verification")
        assert app_write["ok"], app_write
        retained["netpulse-work-journal"] = app_write["id"]
        assert journal.gateway.list(host="lab-machine")[0]["id"] == app_write["id"]
        assert journal.month_report(1)["entries"] == 2
        with ThreadPoolExecutor(max_workers=6) as clients:
            ids = list(clients.map(lambda _: append("repeat"), range(6)))
        assert ids[0] is not None and len(set(ids)) == 1, ids
        assert api(data={"request_id":"netpulse-ci-write-repeat","text":"different"})[0] == 409

        guests[first].kill()
        guests[first].wait(timeout=10)
        (WORK / f"vm-{first+1}.pid").unlink()
        rest = [i for i in range(3) if i != first]
        next_leader = wait(lambda: elected(rest), "majority after leader VM kill")[0]
        assert next_leader != first
        wait(lambda: append("after-crash"), "commit on successor")
        assert all(snapshot().get(item) == rowid for item,rowid in retained.items())
        guests[first] = start_guest(first + 1, logs)
        wait(lambda: request(ORIGINS[first], "/readyz")[0] == 200, "restarted disk", seconds=65)

        old = wait(lambda: elected(range(3)), "healthy majority before partition")[0]
        isolate(old)
        majority = [i for i in range(3) if i != old]
        try:
            # Request the isolated VM directly over its still reachable TLS API.
            # A send that times out or redirects does not count as a commit.
            def isolated_write():
                try:
                    status, result = request(ORIGINS[old], "/db/execute?redirect&timeout=600ms", [[
                        "INSERT INTO netpulse_journal(request_id,timestamp,source,host,user_name,text,minutes) VALUES(?,?,?,?,?,?,?)",
                        "isolated-leader-probe", "2026-01-01T00:00:00Z", "manual", "", "", "isolated-attempt", 0,
                    ]])
                except OSError:
                    return
                assert status != 200 or result.get("error") or any(item.get("error") for item in result.get("results", [])), (status, result)

            isolated_write()
            new = wait(lambda: elected(majority), "quorum leader during partition")[0]
            assert new != old
            wait(lambda: append("after-partition"), "write on remaining quorum")
            for _ in range(3):
                isolated_write()
            assert all(snapshot().get(item) == rowid for item,rowid in retained.items())
            evidence["partition"] = {"isolated": old + 1, "quorum_leader": new + 1,
                                     "isolated_commit_acknowledged": False}
        finally:
            heal()
        wait(lambda: elected(range(3)), "convergence after network repair")
        evidence["leader_vm_crash"] = {"stopped": first + 1, "successor": next_leader + 1}
        final = snapshot()
        assert final == retained, (final, retained)
        assert len(set(final.values())) == len(retained)
        evidence.update({"guests": 3, "acknowledged": retained, "missing_acknowledged": []})
        (RESULTS / "report.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(evidence, indent=2), flush=True)
    finally:
        if gateway:
            gateway.terminate()
            gateway.wait(timeout=8)
        for i,guest in enumerate(guests,1):
            if guest.poll() is None:
                guest.kill()
            guest.wait(timeout=8)
            (WORK / f"vm-{i}.pid").unlink(missing_ok=True)
        for log in logs:
            log.close()


if __name__ == "__main__":
    main()
