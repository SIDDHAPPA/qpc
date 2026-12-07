"""Run a WSGI app (Flask, Django-WSGI, Bottle ...) behind QPC.

    app = QPCMiddleware(WSGIAdapter(flask_app), agent)

The adapter buffers the request body (WSGI is synchronous) but streams the
response as the app yields it."""
from __future__ import annotations

import asyncio
import io
import tempfile

_END = object()


class WSGIAdapter:
    def __init__(self, app, spool: int = 1 << 20):
        self.app, self.spool = app, spool

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                m = await receive()
                if m["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                else:
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        body = tempfile.SpooledTemporaryFile(self.spool)
        size = 0
        while True:
            m = await receive()
            if m["type"] != "http.request":
                return
            body.write(m.get("body", b"")); size += len(m.get("body", b""))
            if not m.get("more_body"):
                break
        body.seek(0)

        environ = {
            "REQUEST_METHOD": scope["method"], "SCRIPT_NAME": scope.get("root_path", ""),
            "PATH_INFO": scope["path"].encode("utf8").decode("latin1"),  # already decoded once by the server
            "QUERY_STRING": scope["query_string"].decode("latin1"),
            "SERVER_PROTOCOL": f"HTTP/{scope.get('http_version', '1.1')}",
            "SERVER_NAME": (scope.get("server") or ("localhost", 80))[0],
            "SERVER_PORT": str((scope.get("server") or ("localhost", 80))[1] or 80),
            "REMOTE_ADDR": (scope.get("client") or ("", 0))[0],
            "CONTENT_LENGTH": str(size),
            "wsgi.version": (1, 0), "wsgi.url_scheme": scope.get("scheme", "http"),
            "wsgi.input": body, "wsgi.errors": io.StringIO(),
            "wsgi.multithread": True, "wsgi.multiprocess": False, "wsgi.run_once": False,
        }
        for k, v in scope["headers"]:
            if b"_" in k:
                continue  # WSGI folds '_' and '-' together: ignore ambiguous names (as nginx does)
            k, v = k.decode("latin1").upper().replace("-", "_"), v.decode("latin1")
            if k == "CONTENT_TYPE":
                environ["CONTENT_TYPE"] = v
            elif k != "CONTENT_LENGTH":
                environ["HTTP_" + k] = environ["HTTP_" + k] + "," + v if "HTTP_" + k in environ else v

        peer = (scope.get("qpc") or {}).get("peer")
        if peer:
            environ["qpc.peer"] = peer  # verified caller; prefer this over the header
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue()
        state = {"head": None}

        def put(x):
            loop.call_soon_threadsafe(q.put_nowait, x)

        def start_response(status, headers, exc_info=None):
            state["head"] = (int(status.split(" ", 1)[0]),
                             [(k.lower().encode("latin1"), v.encode("latin1")) for k, v in headers])
            return lambda data: put(("body", data))

        def run():
            try:
                result = self.app(environ, start_response)
                try:
                    for chunk in result:
                        if chunk:
                            put(("body", chunk))
                        if state["head"] is not None:
                            put(("head", state["head"]))
                finally:
                    if hasattr(result, "close"):
                        result.close()
                put(("head", state["head"]))
            except Exception as e:  # noqa: BLE001
                put(("error", e))
            finally:
                put(_END)

        fut = loop.run_in_executor(None, run)
        sent_head = False
        try:
            while True:
                item = await q.get()
                if item is _END:
                    break
                kind, val = item
                if kind == "error":
                    if not sent_head:
                        await send({"type": "http.response.start", "status": 500, "headers": []})
                        await send({"type": "http.response.body", "body": b"internal error"})
                        sent_head = True
                    break
                if kind == "head" and not sent_head and val is not None:
                    await send({"type": "http.response.start", "status": val[0], "headers": val[1]})
                    sent_head = True
                elif kind == "body":
                    if not sent_head and state["head"] is not None:
                        await send({"type": "http.response.start", "status": state["head"][0],
                                    "headers": state["head"][1]})
                        sent_head = True
                    await send({"type": "http.response.body", "body": val, "more_body": True})
            if sent_head:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            else:
                await send({"type": "http.response.start", "status": 500, "headers": []})
                await send({"type": "http.response.body", "body": b""})
        finally:
            await fut
            body.close()
