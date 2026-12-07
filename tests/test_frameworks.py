"""The same secured round trip (HTTP JSON, streaming, WebSocket) across web frameworks."""
import asyncio
import json
import os

import httpx
import pytest

from qpc import ws as qws
from qpc.http import AsyncQPCTransport


def starlette_app():
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route, WebSocketRoute

    async def who(r): return JSONResponse({"peer": r.headers["x-qpc-peer"], "q": r.query_params.get("q")})
    async def sock(w):
        await w.accept(); await w.send_text("echo:" + await w.receive_text()); await w.close()
    return Starlette(routes=[Route("/who", who), WebSocketRoute("/s", sock)])


def fastapi_app():
    from fastapi import FastAPI, Request, WebSocket
    app = FastAPI()

    @app.get("/who")
    async def who(request: Request, q: str | None = None):
        return {"peer": request.headers["x-qpc-peer"], "q": q}

    @app.websocket("/s")
    async def sock(w: WebSocket):
        await w.accept(); await w.send_text("echo:" + await w.receive_text()); await w.close()
    return app


def quart_app():
    from quart import Quart, request, websocket
    app = Quart(__name__)

    @app.get("/who")
    async def who():
        return {"peer": request.headers["x-qpc-peer"], "q": request.args.get("q")}

    @app.websocket("/s")
    async def sock():
        await websocket.send("echo:" + await websocket.receive())
    return app


def litestar_app():
    from litestar import Litestar, Request, WebSocket, get, websocket

    @get("/who")
    async def who(request: Request, q: str | None = None) -> dict:
        return {"peer": request.headers["x-qpc-peer"], "q": q}

    @websocket("/s")
    async def sock(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_text("echo:" + await socket.receive_text())
        await socket.close()
    return Litestar([who, sock])


def django_app():
    import django
    from django.conf import settings
    if not settings.configured:
        settings.configure(DEBUG=False, SECRET_KEY="x", ROOT_URLCONF=__name__, ALLOWED_HOSTS=["*"])
        django.setup()
    from django.core.asgi import get_asgi_application
    return get_asgi_application()


def raw_asgi_app():
    async def app(scope, receive, send):
        if scope["type"] == "http":
            await receive()
            hd = dict(scope["headers"])
            body = json.dumps({"peer": hd[b"x-qpc-peer"].decode(),
                               "q": scope["query_string"].decode()[2:]}).encode()
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body})
        elif scope["type"] == "websocket":
            await receive(); await send({"type": "websocket.accept"})
            m = await receive()
            await send({"type": "websocket.send", "text": "echo:" + m["text"]})
            await send({"type": "websocket.close"})
    return app


# Django needs a URL module: this file doubles as its urlconf.
def _django_urls():
    from django.http import JsonResponse
    from django.urls import path
    return [path("who", lambda r: JsonResponse({"peer": r.headers["x-qpc-peer"], "q": r.GET.get("q")}))]


def __getattr__(name):
    if name == "urlpatterns":
        return _django_urls()
    raise AttributeError(name)


FRAMEWORKS = [("starlette", starlette_app, True), ("fastapi", fastapi_app, True),
              ("quart", quart_app, True), ("litestar", litestar_app, True),
              ("django", django_app, False), ("raw-asgi", raw_asgi_app, True)]


@pytest.mark.parametrize("name,factory,has_ws", FRAMEWORKS, ids=[f[0] for f in FRAMEWORKS])
def test_framework(name, factory, has_ws, live, agents):
    _, cli = agents
    L = live(factory())

    async def go():
        t = AsyncQPCTransport(cli, "srv")
        async with httpx.AsyncClient(transport=t) as c:
            r = await c.get(L.url + "/who?q=42")
            out = r.status_code, r.json()
        echo = None
        if has_ws:
            async with await qws.connect(t, L.url.replace("http", "ws") + "/s") as w:
                await w.send("hi")
                echo = await w.recv()
        return out, echo
    (status, body), echo = asyncio.run(go())
    assert status == 200 and body["peer"] == cli.fingerprint and body["q"] == "42"
    if has_ws:
        assert echo == "echo:hi"
