import asyncio
import json

import httpx
from flask import Flask, Response, request

from qpc.http import AsyncQPCTransport, QPCTransport
from qpc.wsgi import WSGIAdapter


def plain_wsgi(environ, start_response):
    body = environ["wsgi.input"].read()
    out = json.dumps({"peer": environ["HTTP_X_QPC_PEER"], "q": environ["QUERY_STRING"],
                      "n": len(body), "path": environ["PATH_INFO"]}).encode()
    start_response("200 OK", [("Content-Type", "application/json")])
    return [out]


flask_app = Flask(__name__)

@flask_app.post("/echo")
def echo():
    return {"got": request.get_json(), "peer": request.headers["x-qpc-peer"]}

@flask_app.get("/stream")
def stream():
    import time
    def gen():
        for i in range(3):
            yield f"data: {i}\n\n"
            time.sleep(0.3)
    return Response(gen(), mimetype="text/event-stream")

@flask_app.get("/boom")
def boom():
    raise RuntimeError("secret")


def test_plain_wsgi(live, agents):
    _, cli = agents
    L = live(WSGIAdapter(plain_wsgi))
    with httpx.Client(transport=QPCTransport(cli, "srv")) as c:
        r = c.post(L.url + "/a%20b?x=1", content=b"12345").json()
    assert r == {"peer": cli.fingerprint, "q": "x=1", "n": 5, "path": "/a b"}


def test_flask_json_streaming_and_errors(live, agents):
    _, cli = agents
    L = live(WSGIAdapter(flask_app))

    async def go():
        async with httpx.AsyncClient(transport=AsyncQPCTransport(cli, "srv")) as c:
            j = (await c.post(L.url + "/echo", json={"a": 1})).json()
            chunks = []
            async with c.stream("GET", L.url + "/stream") as r:
                async for ch in r.aiter_bytes():
                    chunks.append(ch)
            e = await c.get(L.url + "/boom")
            return j, b"".join(chunks), e.status_code, e.text
    j, sse, status, text = asyncio.run(go())
    assert j == {"got": {"a": 1}, "peer": cli.fingerprint}
    assert sse == b"data: 0\n\ndata: 1\n\ndata: 2\n\n"
    assert status == 500 and "secret" not in text
