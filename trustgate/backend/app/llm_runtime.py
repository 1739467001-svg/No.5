from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None

from .config import LLM_API_KEY, LLM_BASE_URL, LLM_MODEL


def _load_local_env() -> Dict[str, str]:
    """Read optional git-ignored trustgate/.env file if present."""
    env_map: Dict[str, str] = {}
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if not env_path.exists():
        return env_map
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            env_map[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return env_map


class RuntimeLLMManager:
    """In-memory runtime Cloud API manager supporting both OpenAI-compatible and Anthropic Messages formats."""

    def __init__(self) -> None:
        local_env = _load_local_env()
        self.base_url: str = (
            os.getenv("TRUSTGATE_LLM_BASE_URL")
            or local_env.get("TRUSTGATE_LLM_BASE_URL")
            or LLM_BASE_URL
            or "https://api.deepseek.com/anthropic"
        )
        self.api_key: str = (
            os.getenv("TRUSTGATE_LLM_API_KEY")
            or local_env.get("TRUSTGATE_LLM_API_KEY")
            or LLM_API_KEY
            or ""
        )
        self.model: str = (
            os.getenv("TRUSTGATE_LLM_MODEL")
            or local_env.get("TRUSTGATE_LLM_MODEL")
            or LLM_MODEL
            or "deepseek-flash"
        )
        self.api_format: str = (
            os.getenv("TRUSTGATE_LLM_FORMAT")
            or local_env.get("TRUSTGATE_LLM_FORMAT")
            or "auto"
        )
        self.enabled: bool = bool(self.api_key)
        self.last_tested_at: Optional[str] = None
        self.last_latency_ms: Optional[int] = None

    def _mask_key(self, key: str) -> str:
        if not key:
            return ""
        if len(key) <= 8:
            return "*" * len(key)
        return f"{key[:6]}****{key[-4:]}"

    def _resolve_format(self, base_url: str, api_format: str = "auto") -> str:
        fmt = (api_format or "auto").strip().lower()
        if fmt in ("anthropic", "openai"):
            return fmt
        low = base_url.strip().lower()
        if "anthropic" in low or low.endswith("/messages"):
            return "anthropic"
        return "openai"

    def get_status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled and bool(self.api_key),
            "base_url": self.base_url,
            "model": self.model,
            "api_format": self._resolve_format(self.base_url, self.api_format),
            "api_key_masked": self._mask_key(self.api_key),
            "has_saved_key": bool(self.api_key),
            "last_tested_at": self.last_tested_at,
            "last_latency_ms": self.last_latency_ms,
        }

    def disable(self) -> Dict[str, Any]:
        self.enabled = False
        return self.get_status()

    def _build_endpoint(self, base_url: str, resolved_fmt: str) -> str:
        clean = base_url.strip().rstrip("/")
        if resolved_fmt == "anthropic":
            if clean.endswith("/v1/messages") or clean.endswith("/messages"):
                return clean
            if clean.endswith("/v1"):
                return f"{clean}/messages"
            return f"{clean}/v1/messages"
        if clean.endswith("/chat/completions"):
            return clean
        return f"{clean}/chat/completions"

    def _send_request(
        self,
        base_url: str,
        api_key: str,
        model: str,
        messages: List[Dict[str, str]],
        api_format: str = "auto",
        temperature: float = 0.2,
        max_tokens: int = 800,
        timeout: float = 20.0,
    ) -> Tuple[Optional[str], Optional[int], Optional[str]]:
        if httpx is None:
            return None, None, "缺少 httpx 依赖，无法发起云端 API 调用"

        resolved_fmt = self._resolve_format(base_url, api_format)
        endpoint = self._build_endpoint(base_url, resolved_fmt)

        if resolved_fmt == "anthropic":
            system_parts = [m["content"] for m in messages if m.get("role") == "system"]
            user_msgs = [
                {"role": m["role"], "content": m["content"]}
                for m in messages
                if m.get("role") in ("user", "assistant")
            ]
            if not user_msgs:
                user_msgs = [{"role": "user", "content": "请回复OK"}]
            payload: Dict[str, Any] = {
                "model": model,
                "max_tokens": max_tokens,
                "messages": user_msgs,
            }
            if system_parts:
                payload["system"] = "\n".join(system_parts)
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            }
        else:
            payload = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }

        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, headers=headers, json=payload)

        if resp.status_code >= 400:
            return None, resp.status_code, f"HTTP {resp.status_code}：{resp.text[:260]}"

        data = resp.json()
        if resolved_fmt == "anthropic":
            blocks = data.get("content") or []
            texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
            reply = "\n".join(texts).strip()
        else:
            reply = data.get("choices", [{}])[0].get("message", {}).get("content", "").strip()
        return reply, resp.status_code, None

    def test_and_enable(
        self,
        base_url: str,
        api_key: str,
        model: str,
        api_format: str = "auto",
    ) -> Dict[str, Any]:
        clean_url = base_url.strip().rstrip("/") or self.base_url
        clean_key = api_key.strip() or self.api_key
        clean_model = model.strip() or self.model or "deepseek-flash"
        if not clean_url or not clean_key:
            return {"success": False, "message": "请填写完整的 API Base URL 与 API Key"}

        t0 = time.perf_counter()
        try:
            reply, status_code, err = self._send_request(
                base_url=clean_url,
                api_key=clean_key,
                model=clean_model,
                messages=[{"role": "user", "content": "请仅回复OK"}],
                api_format=api_format,
                temperature=0.0,
                max_tokens=24,
                timeout=15.0,
            )
            latency_ms = int((time.perf_counter() - t0) * 1000)
            if err:
                return {
                    "success": False,
                    "status_code": status_code,
                    "latency_ms": latency_ms,
                    "message": f"接口鉴权或调用失败（{err}）",
                }
            self.base_url = clean_url
            self.api_key = clean_key
            self.model = clean_model
            self.api_format = api_format or "auto"
            self.enabled = True
            self.last_latency_ms = latency_ms
            self.last_tested_at = time.strftime("%Y-%m-%d %H:%M:%S")
            return {
                "success": True,
                "latency_ms": latency_ms,
                "reply_preview": (reply or "OK")[:80],
                "message": f"云端 API 测试通过（{latency_ms} ms，协议：{self._resolve_format(clean_url, self.api_format)}），已自动启用！",
                "config": self.get_status(),
            }
        except Exception as exc:
            return {"success": False, "message": f"连接失败：{exc}"}

    def chat(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 800,
    ) -> Tuple[Optional[str], Optional[str]]:
        if not (self.enabled and self.api_key) or httpx is None:
            return None, "cloud_api_disabled"
        try:
            reply, _, err = self._send_request(
                base_url=self.base_url,
                api_key=self.api_key,
                model=self.model,
                messages=messages,
                api_format=self.api_format,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=25.0,
            )
            if err:
                return None, err
            return reply, None
        except Exception as exc:
            return None, str(exc)


llm_manager = RuntimeLLMManager()
