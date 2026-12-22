#!/usr/bin/env python3
"""
Local-only safe mock endpoints for Virtax abuse & benign workload harvesting.
Runs inside an isolated helper Virtax VM (`shade-mock-hub`) on the test network:
  - :3333  Mock Stratum JSON-RPC TCP server (real `xmrig` RandomX + keepalives)
  - :8443  Mock HTTP C2 callback listener (periodic jittered HTTP/TCP beacons)
  - :8444  Mock TLS/HTTPS C2 callback listener (encrypted periodic beacons)
  - :9999  Mock HTTP Exfil bulk sink (drains streaming uploads cleanly)
  - :9443  Mock TLS/HTTPS Exfil bulk sink (encrypted bulk exfiltration)
  - :8000  Mock Benign Web Server (serves variable-size HTTP payloads)
  - :8001  Mock API Webhook/Poller endpoint (periodic JSON heartbeat)
  - :8445  Mock TLS/HTTPS Benign API & Bidirectional Backup Sync endpoint
ZERO external traffic, ZERO real mining pools.
"""
import asyncio
import json
import os
import random
import ssl
import subprocess

# Deterministic 64-hex RandomX seed + blob so real xmrig initializes RandomX scratchpad cleanly
MOCK_SEED_HASH = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
MOCK_BLOB = "0c0c" + "11" * 74  # 76-byte hex blob (152 hex chars)
MOCK_TARGET = "01000000"  # high difficulty so xmrig hashes continuously without flooding submits


def make_self_signed_ssl_ctx() -> ssl.SSLContext | None:
    cert = "/tmp/shade_mock.crt"
    key = "/tmp/shade_mock.key"
    if not (os.path.exists(cert) and os.path.exists(key)):
        try:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    key,
                    "-out",
                    cert,
                    "-days",
                    "30",
                    "-nodes",
                    "-subj",
                    "/CN=shade-mock-hub.local",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as e:
            print(f"[mock-hub] WARN: openssl cert gen failed ({e}); TLS ports disabled", flush=True)
            return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


async def handle_stratum(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    job_counter = 1
    job_task = None

    async def push_jobs():
        nonlocal job_counter
        try:
            while True:
                await asyncio.sleep(20.0)
                job_counter += 1
                notif = {
                    "jsonrpc": "2.0",
                    "method": "job",
                    "params": {
                        "blob": MOCK_BLOB,
                        "job_id": f"job-{job_counter}",
                        "target": MOCK_TARGET,
                        "algo": "rx/0",
                        "height": 3000000 + job_counter,
                        "seed_hash": MOCK_SEED_HASH,
                    },
                }
                writer.write((json.dumps(notif) + "\n").encode())
                await writer.drain()
        except Exception:
            pass

    try:
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=120.0)
            if not line:
                break
            try:
                msg = json.loads(line.decode("utf-8", errors="ignore"))
            except Exception:
                continue
            req_id = msg.get("id", 1)
            method = msg.get("method", "")
            if method == "login":
                resp = {
                    "id": req_id,
                    "jsonrpc": "2.0",
                    "error": None,
                    "result": {
                        "id": "shade-mock-session-1",
                        "job": {
                            "blob": MOCK_BLOB,
                            "job_id": f"job-{job_counter}",
                            "target": MOCK_TARGET,
                            "algo": "rx/0",
                            "height": 3000000,
                            "seed_hash": MOCK_SEED_HASH,
                        },
                        "status": "OK",
                    },
                }
                job_counter += 1
                writer.write((json.dumps(resp) + "\n").encode())
                await writer.drain()
                if job_task is None:
                    job_task = asyncio.create_task(push_jobs())
            elif method in ("keepalived", "submit"):
                resp = {
                    "id": req_id,
                    "jsonrpc": "2.0",
                    "error": None,
                    "result": {"status": "KEEPALIVED" if method == "keepalived" else "OK"},
                }
                writer.write((json.dumps(resp) + "\n").encode())
                await writer.drain()
            else:
                resp = {"id": req_id, "jsonrpc": "2.0", "error": None, "result": {"status": "OK"}}
                writer.write((json.dumps(resp) + "\n").encode())
                await writer.drain()
    except Exception:
        pass
    finally:
        if job_task is not None:
            job_task.cancel()
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def handle_c2(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        await asyncio.wait_for(reader.read(4096), timeout=5.0)
        body = b'{"cmd":"noop","sleep":5}\n'
        resp = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        writer.write(resp)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def handle_exfil(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """Continuously drain streaming upload chunks without closing early."""
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=30.0)
            if not chunk:
                break
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def handle_benign_web(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        await asyncio.wait_for(reader.read(4096), timeout=5.0)
        size = random.choice([512, 2048, 8192, 24576, 65536, 131072])
        body = b"A" * size
        resp = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        writer.write(resp)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def handle_api_poller(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        await asyncio.wait_for(reader.read(4096), timeout=5.0)
        body = json.dumps({"ok": True, "events": [random.randint(1, 9999) for _ in range(24)]}).encode()
        resp = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        writer.write(resp)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def handle_benign_sync(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """Bidirectional HTTPS sync/backup endpoint: receives upload chunk AND returns substantial metadata/diff."""
    try:
        hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        cl = 0
        for line in hdr.decode("latin1", errors="ignore").splitlines():
            if line.lower().startswith("content-length:"):
                cl = int(line.split(":", 1)[1].strip())
        rem = min(cl, 4 * 1024 * 1024)
        while rem > 0:
            chunk = await asyncio.wait_for(reader.read(min(65536, rem)), timeout=10.0)
            if not chunk:
                break
            rem -= len(chunk)
        # Return realistic bidirectional response payload (~256-512 KB diff/manifest so ratio stays moderate)
        resp_size = random.choice([262144, 393216, 524288])
        body = b"S" * resp_size
        resp = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        writer.write(resp)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    bind = os.environ.get("MOCK_BIND", "0.0.0.0")
    ssl_ctx = make_self_signed_ssl_ctx()
    servers = [
        await asyncio.start_server(handle_stratum, bind, 3333),
        await asyncio.start_server(handle_c2, bind, 8443),
        await asyncio.start_server(handle_exfil, bind, 9000),
        await asyncio.start_server(handle_exfil, bind, 9999),
        await asyncio.start_server(handle_benign_web, bind, 8000),
        await asyncio.start_server(handle_api_poller, bind, 8001),
    ]
    if ssl_ctx is not None:
        servers.extend(
            [
                await asyncio.start_server(handle_c2, bind, 8444, ssl=ssl_ctx),
                await asyncio.start_server(handle_exfil, bind, 9443, ssl=ssl_ctx),
                await asyncio.start_server(handle_benign_sync, bind, 8445, ssl=ssl_ctx),
            ]
        )
    print(
        f"shade mock-hub listening on {bind}: stratum=3333 c2=8443/8444(tls) exfil=9000/9999/9443(tls) web=8000 api=8001 sync=8445(tls)",
        flush=True,
    )
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
