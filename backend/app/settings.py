"""Every setting, from the environment (or a .env beside the cwd), so one image serves a
local run, docker compose and a Hugging Face Space.

The checkpoint is named only by the deployment. There is no fallback repo: a wrong default
would read the wrong adapters' contracts and call them.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    # An OpenAI-compatible server (vLLM with the granite-switch plugins) serving the
    # checkpoint, such as a Hugging Face Inference Endpoint. With or without the trailing /v1.
    endpoint_url: str = ""
    # The name it serves the model under (vLLM --served-model-name).
    model_name: str = "granite-switch"
    # The checkpoint's repo: adapter_index.json and each io.yaml are read from it, the
    # contract for the model actually served.
    model_repo: str = ""
    # Sent to the endpoint and the Hub by this server, never to the browser. Defaults to
    # HF_TOKEN.
    endpoint_token: str = ""
    hf_token: str = ""

    # The playbook assistant's corpus and index.
    playbooks_dir: Path = ROOT / "playbooks"
    extra_playbooks_dir: str = ""
    index_dir: Path = ROOT / "index"
    retrieval: Literal["auto", "bm25", "hybrid"] = "auto"
    embed_device: str = "cpu"
    top_k: int = 4

    # The sample alert queue. Point it at your own JSON file of alerts in the same shape.
    alerts_file: Path = Path(__file__).resolve().parent / "data" / "alerts.json"

    # A SOAR calling /api/soar/v1 sends it as a bearer token. Unset, that API is as open as
    # the rest of the portal's.
    soar_api_key: str = ""

    static_dir: Path = ROOT / "frontend" / "dist"
    github_url: str = ""
    hub_url: str = "https://huggingface.co/spaces/ibm-granite/switch-adapters-hub"
    build_sha: str = "dev"

    @property
    def model_enabled(self) -> bool:
        return bool(self.endpoint_url and self.model_repo)

    @property
    def token(self) -> str:
        return self.endpoint_token or self.hf_token


@lru_cache
def get_settings() -> Settings:
    return Settings()
