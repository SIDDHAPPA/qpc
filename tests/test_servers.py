"""The same secured session, streaming, upload and WebSocket flows on other ASGI servers."""
import asyncio
import hashlib
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from qpc import Agent
from qpc import ws as qws
from qpc.http import AsyncQPCTransport

ROOT = Path(__file__).resolve().parent.parent
SERVERS = {
    "uvicorn": lambda p: [sys.executable, "-m", "uvicorn", "tests._apps:app", "--port", str(p),
                          "--log-level", "error"],
    "hypercorn": lambda p: [sys.executable, "-m", "hypercorn", "tests._apps:app", "-b",
                            f"127.0.0.1:{p}", "--log-level", "error"],
    "daphne": lambda p: [sys.executable, "-m", "daphne", "-b", "127.0.0.1", "-p", str(p),
                         "-v", "0", "tests._apps:app"],
}


@pytest.mark.parametrize("name", list(SERVERS))
def test_server(name, tmp_path):
    pytest.importorskip(name)
    d = tmp_path / "s"
    srv = Agent("srv", directory=str(d), strict=True)
    cli = Agent("cli", directory=str(tmp_path / "c"))
    srv.add_peer("cli", cli.card); cli.add_peer("srv", srv.card)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    env = dict(os.environ, QPC_TEST_DIR=str(d), PYTHONPATH=str(ROOT))
    proc = subprocess.Popen(SERVERS[name](port), cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close(); break
            except OSError:
                if proc.poll() is not None:
                    pytest.fail(proc.stderr.read().decode()[-800:])
                time.sleep(0.1)
        url = f"http://127.0.0.1:{port}"
        big = os.urandom(6 * 1024 * 1024)

        async def go():
            t = AsyncQPCTransport(cli, "srv")
            async with httpx.AsyncClient(transport=t, timeout=60) as c:
                assert (await c.get(url + "/ping")).json()["peer"] == cli.fingerprint
                t0, first, last = time.time(), None, None
                async with c.stream("GET", url + "/sse") as r:
                    async for chunk in r.aiter_bytes():
                        first = first or time.time() - t0; last = time.time() - t0
                assert first < 0.5 < last, (first, last)
                up = (await c.post(url + "/up", content=big)).json()
                assert up == {"sha": hashlib.sha256(big).hexdigest(), "n": len(big)}
            async with await qws.connect(t, url.replace("http", "ws") + "/ws") as w:
                await w.send("hi")
                assert await w.recv() == "echo:hi"
        asyncio.run(go())
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
