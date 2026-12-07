"""Typed function tools that call a QPC-protected HTTP API. The resulting callables work as-is
with Google ADK (`FunctionTool`/plain functions), LangChain (`StructuredTool`), Gemini/OpenAI
automatic function calling, or any framework that reads name, docstring and type hints."""
from __future__ import annotations

import inspect

from ..agent import Agent
from ..http import SecureHTTPClient

_JSON = {"int": int, "str": str, "float": float, "bool": bool}


class RemoteTools:
    def __init__(self, agent: Agent, base_url: str, server: str):
        self.client = SecureHTTPClient(base_url, agent, server=server)

    def function(self, name: str, doc: str, params: dict[str, type], *, path: str | None = None,
                 method: str = "POST", defaults: dict | None = None):
        """Build `name(**params) -> dict`. GET sends params as the query string, others as JSON."""
        defaults = defaults or {}
        client, route = self.client, path or f"/tools/{name}"

        def call(**kwargs):
            body = {k: v for k, v in kwargs.items() if v is not None}
            if method.upper() == "GET":
                from urllib.parse import urlencode
                r = client.request("GET", route + ("?" + urlencode(body) if body else ""))
            else:
                r = client.request(method.upper(), route, json_body=body)
            try:
                data = r.json()
            except ValueError:
                data = {"text": r.text}
            return data if isinstance(data, dict) else {"result": data} | {"status": r.status}

        call.__name__ = name
        call.__qualname__ = name
        call.__doc__ = doc
        call.__signature__ = inspect.Signature(
            [inspect.Parameter(k, inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=t,
                               default=defaults.get(k, inspect.Parameter.empty))
             for k, t in params.items()], return_annotation=dict)
        call.__annotations__ = {**params, "return": dict}
        return call

    def langchain(self, fn):
        from langchain_core.tools import StructuredTool
        return StructuredTool.from_function(fn, name=fn.__name__, description=fn.__doc__)

    def adk(self, fn):
        from google.adk.tools import FunctionTool
        return FunctionTool(fn)
