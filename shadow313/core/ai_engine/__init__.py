# ruff: noqa: S310
"""Unified AI inference engine for Ollama, OpenAI-compatible APIs, and AI gateways."""

from __future__ import annotations

import collections.abc
import json
import os
import socket
import urllib.error
import urllib.request
from urllib.parse import urlsplit


class AIEngine:
    """
    Unified AI inference interface.
    Backends:
      - "ollama"   → http://localhost:11434  (local, default)
      - "openai"   → OpenAI-compatible REST API
      - "gateway"  → Cloudflare AI Gateway or an explicitly configured OpenAI-compatible gateway
      - "disabled" → returns stub messages (offline / CI mode)
    """

    SYSTEM_PROMPT = (
        "You are Shadow313's embedded AI security analyst. "
        "Respond in structured, precise, actionable security-engineering language. "
        "Never fabricate CVEs, exploits, or vulnerability data. "
        "If uncertain, say so explicitly."
    )

    # Maximum characters of context JSON to include in a prompt
    _MAX_CTX_CHARS = 12_000

    # Restrict schemes and known metadata destinations.
    # Endpoint values are administrator-controlled.
    _ALLOWED_SCHEMES = {"http", "https"}
    _BLOCKED_HOSTS = {
        "169.254.169.254",  # AWS/GCP/Azure instance metadata
        "metadata.google.internal",
        "169.254.170.2",  # ECS task metadata
        "100.100.100.200",  # Alibaba Cloud metadata
    }

    def __init__(self, config: dict) -> None:
        self.backend: str = str(config.get("backend", "ollama")).strip().lower()
        configured_model = config.get("model", "mistral:7b")
        if self.backend == "gateway":
            configured_model = (
                os.environ.get("CF_AI_GATEWAY_MODEL", "")
                or os.environ.get("AI_GATEWAY_MODEL", "")
                or configured_model
            ).strip()
        self.model: str = str(configured_model).strip()
        if not self.model:
            raise ValueError("AI model must be a non-empty string")

        try:
            self.timeout = int(config.get("timeout", 120))
            self.ctx_win = int(config.get("context_window", 8192))
        except (TypeError, ValueError) as exc:
            raise ValueError("AI timeout and context_window must be integers") from exc
        if not 1 <= self.timeout <= 3600:
            raise ValueError("AI timeout must be between 1 and 3600 seconds")
        if not 1 <= self.ctx_win <= 1_000_000:
            raise ValueError("AI context_window must be between 1 and 1000000 tokens")

        configured_endpoint = config.get("endpoint")
        if configured_endpoint is not None and not isinstance(configured_endpoint, str):
            raise ValueError("AI endpoint must be a string")
        local_defaults = {"http://localhost:11434", "http://ollama:11434"}
        if self.backend == "gateway":
            account_id = os.environ.get("CF_ACCOUNT_ID", "").strip()
            gateway_id_env = (
                os.environ.get("CF_AI_GATEWAY_ID", "")
                or os.environ.get("AI_GATEWAY_ID", "")
                or "default"
            ).strip()
            cloudflare_endpoint = (
                f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1"
                if account_id and gateway_id_env
                else ""
            )
            endpoint_default = (
                os.environ.get("CF_AI_GATEWAY_ENDPOINT", "").strip()
                or cloudflare_endpoint
                or os.environ.get("AI_GATEWAY_ENDPOINT", "").strip()
            )
        elif self.backend == "openai":
            endpoint_default = "https://api.openai.com/v1"
        else:
            endpoint_default = "http://localhost:11434"
        if not configured_endpoint or (
            self.backend in {"openai", "gateway"}
            and configured_endpoint.rstrip("/") in local_defaults
        ):
            configured_endpoint = endpoint_default
        if self.backend == "gateway" and not configured_endpoint:
            raise ValueError(
                "AI_GATEWAY_ENDPOINT must be configured; the gateway has no implicit provider"
            )
        raw_endpoint = configured_endpoint.rstrip("/")
        self.endpoint: str = self._validate_endpoint(raw_endpoint)
        if (
            self.backend == "gateway"
            and urlsplit(self.endpoint).hostname == "ai-gateway.vercel.sh"
        ):
            raise ValueError(
                "Vercel AI Gateway is retired for this project; configure Cloudflare AI Gateway"
            )
        if self.backend == "gateway":
            self._api_key = (
                os.environ.get("CF_AI_GATEWAY_API_TOKEN", "")
                or config.get("gateway_api_key", "")
                or os.environ.get("AI_GATEWAY_API_KEY", "")
            )
            endpoint_parts = urlsplit(self.endpoint)
            self._cloudflare_gateway = (
                endpoint_parts.hostname == "api.cloudflare.com"
                and "/accounts/" in endpoint_parts.path
                and "/ai/v1" in endpoint_parts.path
            )
            self.gateway_id = str(
                config.get("gateway_id", "")
                or os.environ.get("CF_AI_GATEWAY_ID", "")
                or os.environ.get("AI_GATEWAY_ID", "")
                or ("default" if self._cloudflare_gateway else "")
            ).strip()
            if self._cloudflare_gateway and self.model == "mistral:7b":
                raise ValueError(
                    "Set ai.model to a Cloudflare model ID (provider/model or @cf/...)"
                )
        elif self.backend == "openai":
            self._api_key = config.get("openai_api_key", "") or os.environ.get(
                "OPENAI_API_KEY", ""
            )
            self.gateway_id = ""
            self._cloudflare_gateway = False
        else:
            self._api_key = ""
            self.gateway_id = ""
            self._cloudflare_gateway = False

    def _validate_endpoint(self, endpoint: str) -> str:
        """Validate an administrator-configured HTTP(S) AI endpoint."""
        from ipaddress import IPv4Address, IPv6Address, ip_address
        from urllib.parse import urlsplit

        parsed = urlsplit(endpoint)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if scheme not in self._ALLOWED_SCHEMES:
            raise ValueError("AI endpoint must use http or https")
        if not host or parsed.username is not None or parsed.password is not None:
            raise ValueError("AI endpoint must include a host and must not include user info")
        if parsed.query or parsed.fragment:
            raise ValueError("AI endpoint must not include a query string or fragment")
        # Accessing .port validates malformed port strings before any urllib.request.
        _ = parsed.port
        if host in self._BLOCKED_HOSTS:
            raise ValueError(f"AI endpoint host '{host}' is blocked")

        normalized_host = host
        try:
            ipv6 = IPv6Address(host)
        except ValueError:
            ipv6 = None
        if ipv6 and ipv6.ipv4_mapped:
            normalized_host = str(ipv6.ipv4_mapped)

        # urllib/libc accept legacy IPv4 forms such as 2130706433, 0177.0.0.1,
        # and 0x7f000001. Normalize numeric address components before policy checks.
        parts = host.split(".")
        numeric_ipv4_candidate = len(parts) <= 4 and all(
            part
            and (
                all(char in "0123456789" for char in part)
                or (
                    part.lower().startswith("0x")
                    and len(part) > 2
                    and all(char in "0123456789abcdef" for char in part[2:])
                )
            )
            for part in parts
        )
        if numeric_ipv4_candidate:
            try:
                normalized_host = str(IPv4Address(socket.inet_aton(host)))
            except OSError as exc:
                raise ValueError("AI endpoint contains an invalid numeric IPv4 host") from exc

        if normalized_host in self._BLOCKED_HOSTS or normalized_host.startswith(
            ("169.254.", "fd00:", "fe80:", "fc00:")
        ):
            raise ValueError(
                f"AI endpoint host '{host}' is in a blocked link-local or metadata range"
            )

        try:
            address = ip_address(normalized_host)
        except ValueError:
            address = None
        if address and (address.is_link_local or address.is_unspecified or address.is_multicast):
            raise ValueError(f"AI endpoint IP '{host}' is not a permitted destination")
        if self.backend in {"openai", "gateway"}:
            if host == "localhost" or host.endswith((".localhost", ".local")):
                raise ValueError("Cloud AI endpoints must not target local hostnames")
            if address is not None and not address.is_global:
                raise ValueError(f"Cloud AI endpoint IP '{host}' must be globally routable")
        return endpoint

    # ── Public API ────────────────────────────────────────────────────────────
    def chat(
        self,
        user_prompt: str,
        system_prompt: str | None = None,
        context: dict | None = None,
    ) -> str:
        """Send a prompt and return the full response string."""
        if self.backend == "disabled":
            return "[AI disabled — set backend in config.yaml]"

        sys_p = system_prompt or self.SYSTEM_PROMPT
        if context:
            ctx_str = self._truncate_context(context)
            user_prompt = f"Context:\n{ctx_str}\n\n{user_prompt}"

        if self.backend == "ollama":
            return self._ollama_chat(sys_p, user_prompt)
        if self.backend in {"openai", "gateway"}:
            return self._openai_chat(sys_p, user_prompt)
        return "[Unknown AI backend]"

    def stream(
        self,
        user_prompt: str,
        system_prompt: str | None = None,
    ) -> collections.abc.Generator[str, None, None]:
        """Stream Ollama tokens; other compatible providers yield one full response chunk."""
        if self.backend == "disabled":
            yield "[AI disabled]"
            return
        if self.backend == "ollama":
            yield from self._ollama_stream(system_prompt or self.SYSTEM_PROMPT, user_prompt)
        else:
            # FIX: pass system_prompt correctly for non-ollama backends
            yield self.chat(user_prompt, system_prompt=system_prompt)

    def is_available(self) -> bool:
        """Check local Ollama connectivity or cloud-provider credential configuration."""
        if self.backend == "disabled":
            return False
        if self.backend == "gateway":
            if not self._api_key:
                return False
            # Cloudflare's REST API auto-creates/routes third-party models
            # through the default gateway when the header is omitted. Workers
            # AI models require an explicit gateway ID.
            if (
                self._cloudflare_gateway
                and self.model.startswith("@cf/")
                and not self.gateway_id
            ):
                return False
        try:
            if self.backend == "ollama":
                req = urllib.request.Request(f"{self.endpoint}/api/tags", method="GET")
                with urllib.request.urlopen(req, timeout=5):  # nosec B310
                    return True
            # For openai-compatible, just check the key is set
            return bool(self._api_key) and (
                self.backend != "gateway"
                or not self._cloudflare_gateway
                or bool(self.gateway_id)
            )
        except Exception:
            return False

    def list_models(self) -> list[str]:
        """Return available model names (Ollama only)."""
        if self.backend != "ollama":
            return []
        try:
            req = urllib.request.Request(f"{self.endpoint}/api/tags", method="GET")
            with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
                data = json.loads(resp.read())
                return [m["name"] for m in data.get("models", [])]
        except Exception:
            return []

    # ── Context truncation ────────────────────────────────────────────────────
    def _truncate_context(self, context: dict) -> str:
        """Serialize context and truncate to avoid exceeding context window."""
        try:
            full = json.dumps(context, indent=2, default=str)
        except Exception:
            full = str(context)
        if len(full) > self._MAX_CTX_CHARS:
            full = full[: self._MAX_CTX_CHARS] + "\n... [truncated]"
        return full

    # ── Ollama backend ────────────────────────────────────────────────────────
    def _ollama_chat(self, system: str, user: str) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "options": {"num_ctx": self.ctx_win},
        }
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            f"{self.endpoint}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                data = json.loads(resp.read())
                return data.get("message", {}).get("content", "").strip()
        except urllib.error.URLError as exc:
            return f"[AI error — Ollama unreachable: {exc.reason}]"
        except Exception as exc:
            return f"[AI error: {exc}]"

    def _ollama_stream(self, system: str, user: str) -> collections.abc.Generator[str, None, None]:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": True,
            "options": {"num_ctx": self.ctx_win},
        }
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            f"{self.endpoint}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                # FIX: add packet counter to prevent infinite loop if 'done' never arrives
                max_packets = 10_000
                count = 0
                for line in resp:
                    count += 1
                    if count > max_packets:
                        yield "\n[stream truncated — max packets reached]"
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line)
                        token = chunk.get("message", {}).get("content", "")
                        if token:
                            yield token
                        if chunk.get("done"):
                            break
                    except json.JSONDecodeError:
                        continue
        except Exception as exc:
            yield f"[AI stream error: {exc}]"

    # ── OpenAI-compatible backend ─────────────────────────────────────────────
    def _openai_chat(self, system: str, user: str) -> str:
        if not self._api_key:
            return "[AI error — configure the selected provider API key]"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": self.ctx_win,
        }
        body = json.dumps(payload).encode()
        endpoint_path = urlsplit(self.endpoint).path.rstrip("/")
        if endpoint_path.endswith(("/v1", "/openai")):
            request_url = f"{self.endpoint}/chat/completions"
        else:
            request_url = f"{self.endpoint}/v1/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }
        if self.backend == "gateway" and self._cloudflare_gateway and self.gateway_id:
            headers["cf-aig-gateway-id"] = self.gateway_id
        req = urllib.request.Request(
            request_url,
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                data = json.loads(resp.read())
                return data["choices"][0]["message"]["content"].strip()
        except Exception as exc:
            return f"[AI error: {exc}]"
