# ruff: noqa: S310
"""Unified AI inference engine for Ollama, OpenAI-compatible APIs, and AI gateways."""

from __future__ import annotations

import collections.abc
import http.client
import json
import os
import socket
import urllib.error
import urllib.request


class AIEngine:
    """
    Unified AI inference interface.
    Backends:
      - "ollama"   → http://localhost:11434  (local, default)
      - "openai"   → OpenAI-compatible REST API
      - "gateway"  → Vercel AI Gateway or a configured OpenAI-compatible gateway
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
        self.model: str = str(config.get("model", "matarmohamad313/shadow313-nexus:latest")).strip()
        if not self.model:
            raise ValueError("AI model must be a non-empty string")
        self._resolved_model: str | None = None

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
            endpoint_default = os.environ.get(
                "AI_GATEWAY_ENDPOINT", "https://ai-gateway.vercel.sh/v1"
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
        raw_endpoint = configured_endpoint.rstrip("/")
        self.endpoint: str = self._validate_endpoint(raw_endpoint)
        if self.backend == "gateway":
            self._api_key = config.get("gateway_api_key", "") or os.environ.get(
                "AI_GATEWAY_API_KEY", ""
            )
        elif self.backend == "openai":
            self._api_key = config.get("openai_api_key", "") or os.environ.get("OPENAI_API_KEY", "")
        else:
            self._api_key = ""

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

    def _fetch_ollama_models(self) -> list[str]:
        """Fetch model tags from the configured Ollama endpoint."""
        req = urllib.request.Request(f"{self.endpoint}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=min(self.timeout, 10)) as resp:
            body = resp.read(1_048_577)
        if len(body) > 1_048_576:
            raise ValueError("Ollama /api/tags response exceeds the 1 MiB limit")
        data = json.loads(body)
        if not isinstance(data, dict) or not isinstance(data.get("models"), list):
            raise ValueError("Ollama /api/tags response has an invalid structure")
        return [
            item["name"]
            for item in data["models"]
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        ]

    def _resolve_ollama_model(self, models: list[str]) -> str | None:
        """Resolve the configured model to an exact installed Ollama tag."""
        configured = self.model.strip()
        candidates = [configured]
        last_segment = configured.rsplit("/", 1)[-1]
        if ":" not in last_segment:
            candidates.append(f"{configured}:latest")
        elif configured.endswith(":latest"):
            candidates.append(configured[:-7])
        return next((candidate for candidate in candidates if candidate in models), None)

    def availability_status(self) -> dict:
        """Return explicit endpoint, model, and credential availability state."""
        if self.backend == "disabled":
            return {"available": False, "reason": "backend_disabled"}

        if self.backend == "ollama":
            self._resolved_model = None
            try:
                models = self._fetch_ollama_models()
            except urllib.error.HTTPError as exc:
                return {
                    "available": False,
                    "reason": "endpoint_http_error",
                    "http_status": exc.code,
                }
            except TimeoutError:
                return {"available": False, "reason": "endpoint_timeout"}
            except urllib.error.URLError as exc:
                reason = (
                    "endpoint_timeout"
                    if isinstance(exc.reason, TimeoutError)
                    else "endpoint_unavailable"
                )
                return {
                    "available": False,
                    "reason": reason,
                    "error_type": type(exc.reason).__name__,
                }
            except (OSError, ValueError, http.client.HTTPException) as exc:
                return {
                    "available": False,
                    "reason": "invalid_tags_response",
                    "error_type": type(exc).__name__,
                }

            resolved_model = self._resolve_ollama_model(models)
            if resolved_model is None:
                return {
                    "available": False,
                    "reason": "model_unavailable",
                    "configured_model": self.model,
                    "available_models": models,
                }

            self._resolved_model = resolved_model
            return {
                "available": True,
                "reason": "ready",
                "resolved_model": resolved_model,
                "available_models": models,
            }

        if self.backend in {"openai", "gateway"}:
            if self._api_key:
                return {"available": True, "reason": "credentials_configured"}
            return {"available": False, "reason": "credentials_missing"}

        return {"available": False, "reason": "unknown_backend"}

    def is_available(self) -> bool:
        """Check provider readiness, including the exact Ollama model tag."""
        return bool(self.availability_status()["available"])

    def list_models(self) -> list[str]:
        """Return available Ollama model tags; an empty list means lookup failed."""
        if self.backend != "ollama":
            return []
        try:
            return self._fetch_ollama_models()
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
        if self._resolved_model is None:
            status = self.availability_status()
            if not status["available"]:
                return f"[AI error — {status['reason']}]"

        payload = {
            "model": self._resolved_model or self.model,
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
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return "[AI error — configured Ollama model or route not found]"
            return f"[AI error — Ollama HTTP {exc.code}]"
        except TimeoutError:
            return "[AI error — Ollama generation timed out]"
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                return "[AI error — Ollama generation timed out]"
            return "[AI error — Ollama endpoint unreachable]"
        except Exception as exc:
            return f"[AI error — Ollama request failed ({type(exc).__name__})]"

    def _ollama_stream(self, system: str, user: str) -> collections.abc.Generator[str, None, None]:
        if self._resolved_model is None:
            status = self.availability_status()
            if not status["available"]:
                yield f"[AI stream error — {status['reason']}]"
                return

        payload = {
            "model": self._resolved_model or self.model,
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
        except urllib.error.HTTPError as exc:
            yield f"[AI stream error — Ollama HTTP {exc.code}]"
        except TimeoutError:
            yield "[AI stream error — Ollama generation timed out]"
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                yield "[AI stream error — Ollama generation timed out]"
            else:
                yield "[AI stream error — Ollama endpoint unreachable]"
        except Exception as exc:
            yield f"[AI stream error — {type(exc).__name__}]"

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
        req = urllib.request.Request(
            (
                f"{self.endpoint}/chat/completions"
                if self.endpoint.endswith("/v1")
                else f"{self.endpoint}/v1/chat/completions"
            ),
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                data = json.loads(resp.read())
                return data["choices"][0]["message"]["content"].strip()
        except Exception as exc:
            return f"[AI error: {exc}]"
