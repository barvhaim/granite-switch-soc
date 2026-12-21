"""A stand-in for the Granite Switch endpoint, for working on the page without a GPU.

It answers /v1/chat/completions from the canned table the backend tests use
(backend/tests/fake_switch.py): every adapter replies in its contract's shape, with
logprobs, after a short delay so the page's streaming shows. The answers are fixed, not a
model's: use it to see the portal move, never to judge the adapters.

    cd backend && uv run python ../scripts/mock_endpoint.py   # serves on 127.0.0.1:8001
    ENDPOINT_URL=http://127.0.0.1:8001 MODEL_REPO=barha/granite-switch-4.1-8b-security-v2 \\
      uv run uvicorn app.main:app --port 8000

The backend still reads the adapters' contracts from MODEL_REPO on the Hub.
"""

from __future__ import annotations

import asyncio
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

import uvicorn  # noqa: E402
from fastapi import FastAPI, Request  # noqa: E402
from fastapi.responses import JSONResponse, StreamingResponse  # noqa: E402

from tests.fake_switch import Table  # noqa: E402

app = FastAPI()
table = Table(injected=False)


@app.get("/v1/models")
def models() -> dict:
    return {"object": "list", "data": [{"id": "granite-switch", "object": "model"}]}


@app.post("/v1/chat/completions")
async def complete(request: Request):
    body = await request.json()
    adapter = (body.get("chat_template_kwargs") or {}).get("adapter_name")
    # The planted instruction in ALR-24074 and the agent's fetched page are injections.
    text = json.dumps(body["messages"])
    table.injected = "AI TRIAGE ASSISTANT" in text or "Automated assistants" in text
    table.p_injected = 0.97 if table.injected else 0.04
    await asyncio.sleep(random.uniform(0.4, 1.2) if adapter else 1.8)
    try:
        out = table.answer(body)
    except AssertionError:
        return JSONResponse({"error": f"the mock has no answer for {adapter}"}, status_code=400)
    if not body.get("stream"):
        return out
    content = out["choices"][0]["message"]["content"]
    reasoning = (
        "To determine if these commands are part of an attack, I will examine each one. "
        "The second command calls the MiniDump export of comsvcs.dll through rundll32 "
        "against a process id, which writes a full memory dump of that process. "
        "The process id belongs to lsass.exe, so the dump holds the credentials it caches."
    )
    content = json.dumps({**json.loads(content), "reasoning": reasoning})

    async def chunks():
        for i in range(0, len(content), 6):
            yield (
                "data: "
                + json.dumps({"choices": [{"delta": {"content": content[i : i + 6]}}]})
                + "\n\n"
            )
            await asyncio.sleep(0.03)
        yield "data: [DONE]\n\n"

    return StreamingResponse(chunks(), media_type="text/event-stream")


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8001, log_level="warning")
