#!/usr/bin/env python3
"""
Local-only safe mock endpoints for Virtax abuse & benign workload harvesting.
Runs inside an isolated helper Virtax VM (`shade-mock-hub`) on the test network:
  - :3333  Mock Stratum JSON-RPC TCP server (lets real `xmrig` run authentic RandomX + keepalives)
  - :8443  Mock C2 callback listener (accepts periodic jittered HTTP/TCP beacons)
  - :9999  Mock Exfil bulk TCP/HTTP sink (drains uploads cleanly -> high egress/ingress ratio)
  - :8000  Mock Benign Web Server (serves variable-size HTTP payloads)
  - :8001  Mock API Webhook/Poller endpoint (periodic JSON heartbeat for hard-negative testing)
ZERO external traffic, ZERO real mining pools.
"""
import asyncio
import json
import os
import random

# Deterministic 64-hex RandomX seed + blob so real xmrig initializes RandomX scratchpad cleanly
MOCK_SEED_HASH = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
MOCK_BLOB = "0c0c" + "11" * 74  # 76-byte hex blob (152 hex chars)
MOCK_TARGET = "01000000"  # high difficulty so xmrig hashes continuously without flooding submits


async def handle_stratum(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    job_counter = 1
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
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=15.0)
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
        size = random.choice([512, 2048, 8192, 24576, 49152])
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
        body = json.dumps({"ok": True, "events": [random.randint(1, 9999) for _ in range(16)]}).encode()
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


async def main():
    bind = os.environ.get("MOCK_BIND", "0.0.0.0")
    servers = [
        await asyncio.start_server(handle_stratum, bind, 3333),
        await asyncio.start_server(handle_c2, bind, 8443),
        await asyncio.start_server(handle_exfil, bind, 9999),
        await asyncio.start_server(handle_benign_web, bind, 8000),
        await asyncio.start_server(handle_api_poller, bind, 8001),
    ]
    print(f"shade mock-hub listening on {bind}: stratum=3333 c2=8443 exfil=9999 web=8000 api=8001", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
