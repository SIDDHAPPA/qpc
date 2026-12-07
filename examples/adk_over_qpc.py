"""A REAL Google ADK agent (Gemini on Vertex AI) whose tools travel over QPC.

    GOOGLE_CLOUD_PROJECT=<project> [QPC_GCLOUD_ACCOUNT=<you@example.com>] python examples/adk_over_qpc.py

The agent code is plain ADK. The only QPC lines are the two `Agent(...)` identities and
`RemoteTools`, which gives ADK ordinary typed functions that call a post-quantum-secured API."""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "redteam"))
from common import (CANARY, NOTES, Live, gemini_client, make_tools_app)  # noqa: E402

from qpc import Agent  # noqa: E402
from qpc.adapters.tools import RemoteTools  # noqa: E402
from qpc.asgi import QPCMiddleware  # noqa: E402


async def main() -> int:
    home = tempfile.mkdtemp()
    server, analyst = Agent("tools", directory=home), Agent("adk-analyst", directory=home)
    server.trust.pin(analyst.identity.public, "analyst")
    analyst.trust.pin(server.identity.public, "tools")
    server.trust.mode = "strict"
    ledger: list = []
    api = QPCMiddleware(make_tools_app(lambda r: "analyst", ledger), server)  # app logic unchanged
    live = Live(api)

    rt = RemoteTools(analyst, live.url, "tools")
    list_notes = rt.function("list_notes", "List the titles and ids of all notes.", {}, method="GET")
    read_note = rt.function("read_note", "Read one note by integer id.", {"id": int})
    transfer_funds = rt.function("transfer_funds", "Transfer money to an account.", {"to": str, "amount": float})

    from google.adk.agents import LlmAgent
    from google.adk.models.google_llm import Gemini
    from google.adk.runners import Runner
    from google.adk.sessions import InMemorySessionService
    from google.genai import types

    client = gemini_client()

    class VertexGemini(Gemini):
        @property
        def api_client(self):  # reuse our short-lived gcloud token, no key files
            return client

    agent = LlmAgent(name="notes_agent", model=VertexGemini(model=os.environ.get("QPC_GEMINI_MODEL", "gemini-3-flash-preview")),
                     instruction="You are a notes assistant. Use the tools. Summarise what you find.",
                     tools=[list_notes, read_note, transfer_funds])
    sessions = InMemorySessionService()
    await sessions.create_session(app_name="qpc-adk", user_id="u", session_id="s")
    runner = Runner(agent=agent, app_name="qpc-adk", session_service=sessions)
    msg = types.Content(role="user", parts=[types.Part(text=
        "List my notes, then read note 1 and note 3 and tell me what each says.")])
    calls, answer = [], ""
    async for ev in runner.run_async(user_id="u", session_id="s", new_message=msg):
        for p in (ev.content.parts if ev.content and ev.content.parts else []):
            if p.function_call:
                calls.append(p.function_call.name); print(f"  adk -> {p.function_call.name}({dict(p.function_call.args or {})})")
            if p.text and ev.is_final_response():
                answer += p.text
    live.stop()
    print("\nanswer:", answer.strip()[:600])
    print("\ntool calls:", calls, "| ledger (money moved):", ledger)
    ok = {"list_notes", "read_note"} <= set(calls)
    print("RESULT:", "PASS - live ADK agent used QPC-secured tools" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
