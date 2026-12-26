"""Opt-in local summary provider. No default model, route, download or remote fallback."""
from dataclasses import dataclass
import json
import re

import httpx

from app.llm_gateway.gateway import Response, Summary, _unique_fields

_ORIGIN = "http://127.0.0.1:11434"
_CONTEXT = 4096
_OUTPUT = 256
_MAX_BYTES = 256 * 1024


async def _json(client, path, payload=None):
    method = "GET" if payload is None else "POST"
    async with client.stream(method, path, json=payload) as response:
        if (response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity"
                or response.headers.get("content-type", "").split(";")[0].strip() != "application/json"):
            raise ValueError("Unexpected local response")
        raw = bytearray()
        async for chunk in response.aiter_bytes():
            if len(raw) + len(chunk) > _MAX_BYTES:
                raise ValueError("Local response too large")
            raw.extend(chunk)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(data, dict) or "error" in data or "remote_host" in data or "remote_model" in data:
        raise ValueError("Invalid local response")
    return data


@dataclass(frozen=True, repr=False)
class OllamaProvider:
    """Only trusted startup code may supply a reviewed local tag and manifest digest."""
    model: str
    digest: str
    cpu_only: bool = False

    def __post_init__(self):
        if (type(self.cpu_only) is not bool or not isinstance(self.model, str) or len(self.model) > 180
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*(?:/[a-zA-Z0-9][a-zA-Z0-9_.-]*){0,2}"
                                    r":[a-zA-Z0-9][a-zA-Z0-9_.-]*", self.model)
                or "cloud" in self.model.lower() or not isinstance(self.digest, str)
                or not re.fullmatch(r"[a-f0-9]{64}", self.digest)):
            raise ValueError("Invalid local model pin")

    def upper_bound(self, text):
        # Reserve the entire input allowance, independent of the model tokenizer.
        if type(text) is not str or not text.strip() or len(text.encode()) > _CONTEXT - _OUTPUT - 16:
            raise ValueError("Local prompt exceeds input allowance")
        return _CONTEXT - _OUTPUT

    @staticmethod
    def _client():
        return httpx.AsyncClient(base_url=_ORIGIN, timeout=8, trust_env=False,
                                 follow_redirects=False, headers={"Accept-Encoding": "identity"})

    async def verify_runtime(self):
        async with self._client() as client:
            return await self._verify(client)

    def _options(self, **kwargs):
        options = dict(num_ctx=_CONTEXT, **kwargs)
        if self.cpu_only:
            options["num_gpu"] = 0
        return options

    async def preload(self):
        """Load only the verified local model, with no prompt or generated tokens."""
        async with self._client() as client:
            await self._verify(client)
            client.timeout = httpx.Timeout(90)
            result = await _json(client, "/api/generate", dict(
                model=self.model, stream=False, keep_alive="5m", options=self._options()))
            if (result.get("model") != self.model or result.get("done") is not True
                    or result.get("done_reason") != "load" or result.get("response") != ""
                    or any(result.get(k) for k in ("eval_count", "prompt_eval_count", "tool_calls", "thinking"))):
                raise ValueError("Unexpected model load")

    async def prepare_dispatch(self):
        await self.verify_runtime()
        return self._generate

    async def _verify(self, client):
        inventory = await _json(client, "/api/tags")
        items = inventory.get("models")
        if not isinstance(items, list) or not all(isinstance(m, dict) for m in items):
            raise ValueError("Invalid local inventory")
        matches = [m for m in items if m.get("name") == self.model]
        if (len(matches) != 1 or matches[0].get("digest") != self.digest
                or "remote_host" in matches[0] or "remote_model" in matches[0]):
            raise ValueError("Local model pin mismatch")
        info = await _json(client, "/api/show", {"model": self.model})
        capabilities = info.get("capabilities")
        if not isinstance(capabilities, list) or "completion" not in capabilities:
            raise ValueError("Local completion unavailable")
        metadata = info.get("model_info")
        if not isinstance(metadata, dict):
            raise ValueError("Missing model metadata")
        architecture = metadata.get("general.architecture")
        if not isinstance(architecture, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", architecture):
            raise ValueError("Missing model architecture")
        context = metadata.get(architecture + ".context_length")
        if type(context) is not int or context < _CONTEXT:
            raise ValueError("Insufficient local context window")
        return dict(context_tokens=context, license_metadata=bool(metadata.get("general.license")))

    async def generate(self, text, max_output):
        dispatch = await self.prepare_dispatch()
        return await dispatch(text, max_output)

    def _response_schema(self, text):
        return Summary.model_json_schema()

    async def _generate(self, text, max_output):
        self.upper_bound(text)
        if type(max_output) is not int or not 1 <= max_output <= _OUTPUT:
            raise ValueError("Invalid local output allowance")
        async with self._client() as client:
            result = await _json(client, "/api/generate", dict(
                model=self.model, raw=True, stream=False, prompt=text,
                format=self._response_schema(text), options=self._options(
                    num_predict=max_output, temperature=0, seed=0)))
        if result.get("model") != self.model or result.get("done") is not True:
            raise ValueError("Unconfirmed local completion")
        inputs, outputs = result.get("prompt_eval_count"), result.get("eval_count")
        if any(type(v) is not int or v < 1 for v in (inputs, outputs)):
            raise ValueError("Missing local token counts")
        # Settle known usage even when the gateway must reject the content.
        body = result.get("response")
        if (result.get("done_reason") != "stop" or type(body) is not str
                or result.get("tool_calls") or result.get("thinking")):
            body = ""
        return Response(body, inputs, outputs)
