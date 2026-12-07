import asyncio
import socket
import threading
import time

import pytest
import uvicorn

from qpc import Agent
from qpc.asgi import QPCMiddleware


class Live:
    def __init__(self, app, srv: Agent, **kw):
        self.mw = QPCMiddleware(app, srv, **kw)
        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        self.server = uvicorn.Server(uvicorn.Config(self.mw, port=self.port, log_level="error",
                                                    ws="websockets-sansio"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.server.started:
                break
            time.sleep(0.05)

    @property
    def url(self): return f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.server.should_exit = True
        self.thread.join(5)


@pytest.fixture()
def agents(tmp_path):
    srv = Agent("srv", directory=str(tmp_path / "s"), strict=True)
    cli = Agent("cli", directory=str(tmp_path / "c"))
    srv.add_peer("cli", cli.card); cli.add_peer("srv", srv.card)
    return srv, cli


@pytest.fixture()
def live(agents):
    made = []

    def make(app, **kw):
        l = Live(app, agents[0], **kw); made.append(l); return l
    yield make
    for l in made:
        l.stop()
