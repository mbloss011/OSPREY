"""Env-driven config, CADENCE-style: local-first, no hardcoded hosts/models.
v0.3: bad env values are rejected with a clear error instead of crashing
at import time, and validate() is called by the CLI doctor command.
"""
from __future__ import annotations
import os
from dataclasses import dataclass
from .errors import ValidationError

def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ValidationError(f"{name} must be an integer, got {raw!r}")

def _bool_env(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).lower() in ("1", "true", "yes", "on")

@dataclass
class Config:
    lmstudio_base_url: str = ""
    big_model: str = "ornith-1.5-9b"
    small_model: str = "liquid/lfm2-1.2b"
    api_token: str = ""
    bind_host: str = "127.0.0.1"  # loopback only, like CADENCE — never override to 0.0.0.0
    bind_port: int = 8775
    data_dir: str = ".osprey"
    mock_llm: bool = False
    def __post_init__(self):
        if not self.lmstudio_base_url:
            self.lmstudio_base_url = os.environ.get("LMSTUDIO_BASE_URL", "http://127.0.0.1:1234/v1")
        if not self.api_token:
            self.api_token = os.environ.get("OSPREY_API_TOKEN", "")
        if self.bind_port == 8775:
            self.bind_port = _int_env("OSPREY_PORT", 8775)
        if not self.data_dir or self.data_dir == ".osprey":
            self.data_dir = os.environ.get("OSPREY_DATA_DIR", ".osprey")
        self.mock_llm = _bool_env("OSPREY_MOCK_LLM", False)
        # models may be overridden by env, defaults above are the local-first picks
        self.big_model = os.environ.get("OSPREY_BIG_MODEL", self.big_model)
        self.small_model = os.environ.get("OSPREY_SMALL_MODEL", self.small_model)
    def validate(self) -> list[str]:
        errs = []
        if not (1 <= self.bind_port <= 65535):
            errs.append(f"bind_port out of range: {self.bind_port}")
        if self.bind_host not in ("127.0.0.1", "::1"):
            errs.append(f"bind_host must stay loopback, got {self.bind_host!r}")
        if not self.lmstudio_base_url.startswith(("http://", "https://")):
            errs.append(f"lmstudio_base_url must be http(s), got {self.lmstudio_base_url!r}")
        if not self.big_model or not self.small_model:
            errs.append("model names must not be empty")
        return errs
