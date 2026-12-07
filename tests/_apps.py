"""Module-level ASGI app so any server (uvicorn, hypercorn, daphne) can import it."""
import asyncio
import hashlib
import json
import os

from starlette.applications import Starlette
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route, WebSocketRoute

from qpc import Agent
from qpc.asgi import QPCMiddleware


async def ping(request):
    return JSONResponse({"peer": request.headers["x-qpc-peer"]})

async def sse(request):
    async def gen():
        for i in range(3):
            yield f"data: {i}\n\n".encode()
            await asyncio.sleep(0.4)
    return StreamingResponse(gen(), media_type="text/event-stream")

async def up(request):
    h, n = hashlib.sha256(), 0
    async for c in request.stream():
        h.update(c); n += len(c)
    return JSONResponse({"sha": h.hexdigest(), "n": n})

async def ws(w):
    await w.accept()
    while True:
        m = await w.receive()
        if m["type"] == "websocket.disconnect":
            return
        await w.send_text("echo:" + (m.get("text") or ""))

inner = Starlette(routes=[Route("/ping", ping), Route("/sse", sse),
                          Route("/up", up, methods=["POST"]), WebSocketRoute("/ws", ws)])
app = QPCMiddleware(inner, Agent("srv", directory=os.environ["QPC_TEST_DIR"], strict=True))
