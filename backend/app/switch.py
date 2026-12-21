"""The Granite Switch endpoint, called one adapter at a time by name.

A Granite Switch checkpoint embeds its adapters behind control tokens; a request picks one
with `chat_template_kwargs.adapter_name`, and the aLoRAs share the base model's KV cache, so
several adapters judging one alert reuse one prefill. Each adapter's contract (its output
schema, its instruction turn and its generation limits) is its io.yaml in the checkpoint's
repo, read at the first call, so the requests match the model actually served.

Every call returns the request it sent (without the token) and the reply, so the page can
show exactly what each adapter was asked.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import yaml

logger = logging.getLogger(__name__)

# Generous: a cold endpoint's first token, and a long reasoning, take a while.
TIMEOUT = httpx.Timeout(120.0, connect=15.0)


class EndpointError(Exception):
    """The endpoint's refusal, with its HTTP status so the page can say what to do."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status_code = status
        self.detail = detail


class UnknownAdapterError(ValueError):
    def __init__(self, name: str):
        super().__init__(f"The model on this deployment has no {name} adapter.")
        self.name = name


@dataclass(frozen=True)
class Contract:
    """An adapter's io.yaml, as far as a direct call needs it."""

    name: str
    technology: str
    response_format: dict | None
    instruction: str | None
    parameters: dict

    @property
    def structured(self) -> bool:
        """Constrain decoding only to JSON objects. A bare string enum ("Yes"/"No") would
        come back quoted, and the io.yaml's two tokens wouldn't fit the quotes."""
        rf = self.response_format or {}
        return rf.get("type") == "object" or "properties" in rf or rf.get("type") == "array"


@dataclass
class Call:
    adapter: str | None
    content: str
    tokens: list[dict]  # logprobs.content: one entry per generated token
    request: dict
    duration_ms: int
    usage: dict = field(default_factory=dict)

    def parsed(self) -> Any:
        return parse_json(self.content)

    def trace(self) -> dict:
        """What the page shows under a step: the request, the raw reply and the cost."""
        return {
            "adapter": self.adapter or "base",
            "request": self.request,
            "raw": self.content,
            "duration_ms": self.duration_ms,
            "usage": self.usage,
        }


def parse_json(text: str) -> Any:
    """The reply's JSON, tolerating a code fence or text around one object."""
    s = (text or "").strip()
    if s.startswith("```"):
        s = s.strip("`")
        s = s[s.find("\n") + 1 :] if "\n" in s else s
    try:
        return json.loads(s)
    except ValueError:
        pass
    start, end = s.find("{"), s.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(s[start : end + 1])
        except ValueError:
            return None
    return None


def label_probs(tokens: list[dict], labels: list[str], exact: bool = False) -> dict[str, float]:
    """The probability of each label at the first generated token that is one of them, from
    its top logprobs, renormalized over the labels. Case and spacing are ignored unless
    `exact` (Decision's single-letter labels). Labels outside the top logprobs count as 0."""

    def key(token: str) -> str:
        return token if exact else token.strip().strip('"').lower()

    wanted = {key(label): label for label in labels}
    for tok in tokens:
        if key(tok.get("token", "")) not in wanted:
            continue
        mass = dict.fromkeys(labels, 0.0)
        for alt in tok.get("top_logprobs") or []:
            label = wanted.get(key(alt.get("token", "")))
            if label is not None:
                mass[label] += math.exp(alt["logprob"])
        total = sum(mass.values())
        if total:
            return {label: p / total for label, p in mass.items()}
        return {label: float(key(tok["token"]) == key(label)) for label in labels}
    return {}


async def read_contracts(repo: str, token: str) -> dict[str, Contract]:
    """adapter_index.json and each io.yaml from the checkpoint's repo (cached by the Hub
    client after the first read)."""
    from huggingface_hub import hf_hub_download

    def fetch(path: str) -> str:
        return open(hf_hub_download(repo, path, token=token or None)).read()  # noqa: SIM115

    index = json.loads(await asyncio.to_thread(fetch, "adapter_index.json"))

    async def one(entry: dict) -> Contract:
        config = yaml.safe_load(await asyncio.to_thread(fetch, entry["io_config"])) or {}
        rf = config.get("response_format")
        return Contract(
            name=entry["adapter_name"],
            technology=entry.get("technology", ""),
            response_format=json.loads(rf) if isinstance(rf, str) else rf,
            instruction=config.get("instruction"),
            parameters=config.get("parameters") or {},
        )

    contracts = await asyncio.gather(*(one(e) for e in index["adapters"]))
    return {c.name: c for c in contracts}


OnText = Callable[[str], Awaitable[None]]


class Switch:
    def __init__(
        self,
        url: str,
        model: str,
        repo: str,
        token: str,
        contracts: dict[str, Contract] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.url = url.rstrip("/").removesuffix("/v1")
        self.model, self.repo, self.token = model, repo, token
        self.contracts = contracts
        self._lock = asyncio.Lock()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._client = httpx.AsyncClient(
            base_url=self.url, headers=headers, timeout=TIMEOUT, transport=transport
        )

    @property
    def adapters(self) -> set[str]:
        return set(self.contracts or {})

    async def ready(self) -> None:
        async with self._lock:
            if self.contracts is None:
                self.contracts = await read_contracts(self.repo, self.token)
                logger.info(
                    "%d adapters: %s", len(self.contracts), ", ".join(sorted(self.contracts))
                )

    async def aclose(self) -> None:
        await self._client.aclose()

    def contract(self, name: str) -> Contract:
        if not self.contracts or name not in self.contracts:
            raise UnknownAdapterError(name)
        return self.contracts[name]

    async def call(
        self,
        adapter: str | None,
        messages: list[dict],
        *,
        instruction_args: dict | None = None,
        documents: list[dict] | None = None,
        top_logprobs: int = 0,
        max_tokens: int | None = None,
        on_text: OnText | None = None,
    ) -> Call:
        """One chat completion, through `adapter` or the base model (None).

        An adapter's io.yaml instruction, when it has one, is a last user turn formatted
        with `instruction_args`, as Mellea does; its parameters set the limits; its schema,
        when it's a JSON object, constrains decoding."""
        await self.ready()
        msgs = list(messages)
        body: dict[str, Any] = {"model": self.model, "temperature": 0.0}
        if adapter is not None:
            c = self.contract(adapter)
            if c.instruction:
                args = {
                    "last_message": msgs[-1]["content"] if msgs else "",
                    **(instruction_args or {}),
                }
                msgs.append({"role": "user", "content": c.instruction.format(**args)})
            body["max_completion_tokens"] = c.parameters.get("max_completion_tokens", 256)
            body["temperature"] = c.parameters.get("temperature", 0.0)
            body["chat_template_kwargs"] = {"adapter_name": adapter}
            if c.structured:
                body["structured_outputs"] = {"json": c.response_format}
        else:
            body["max_completion_tokens"] = 512
        if max_tokens is not None:
            body["max_completion_tokens"] = max_tokens
        if documents:
            body["documents"] = documents
        if top_logprobs:
            body["logprobs"] = True
            body["top_logprobs"] = top_logprobs
        body["messages"] = msgs

        started = time.perf_counter()
        if on_text is None:
            out = await self._post(body)
            choice = (out.get("choices") or [{}])[0]
            content = (choice.get("message") or {}).get("content") or ""
            tokens = (choice.get("logprobs") or {}).get("content") or []
            usage = out.get("usage") or {}
        else:
            content, usage = await self._stream(body, on_text)
            tokens = []
        return Call(
            adapter=adapter,
            content=content,
            tokens=tokens,
            request=body,
            duration_ms=round((time.perf_counter() - started) * 1000),
            usage=usage,
        )

    async def _post(self, body: dict) -> dict:
        try:
            resp = await self._client.post("/v1/chat/completions", json=body)
        except httpx.TimeoutException as error:
            raise TimeoutError("The endpoint took too long to answer.") from error
        if resp.status_code >= 400:
            raise EndpointError(resp.status_code, _detail(resp))
        return resp.json()

    async def _stream(self, body: dict, on_text: OnText) -> tuple[str, dict]:
        body = {**body, "stream": True, "stream_options": {"include_usage": True}}
        parts: list[str] = []
        usage: dict = {}
        try:
            async with self._client.stream("POST", "/v1/chat/completions", json=body) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    raise EndpointError(resp.status_code, _detail(resp))
                async for line in resp.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    chunk = json.loads(data)
                    usage = chunk.get("usage") or usage
                    for choice in chunk.get("choices") or []:
                        delta = (choice.get("delta") or {}).get("content")
                        if delta:
                            parts.append(delta)
                            await on_text(delta)
        except httpx.TimeoutException as error:
            raise TimeoutError("The endpoint took too long to answer.") from error
        return "".join(parts), usage


def _detail(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        msg = data.get("message") or data.get("error") or data.get("detail") or ""
        if isinstance(msg, dict):
            msg = msg.get("message", "")
        return str(msg)[:300] or f"HTTP {resp.status_code}"
    except ValueError:
        return (resp.text or f"HTTP {resp.status_code}")[:300]
