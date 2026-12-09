# Telegram bot — Windows-host Ollama provider

The Telegram bot runs in Docker but uses the Ollama service on the Windows host by default. The bot container resolves the host through `host.docker.internal`; it does not need to start or download a second Ollama model for Telegram.

## Defaults

- Endpoint: `http://host.docker.internal:11434`
- Model: `matarmohamad313/shadow313-nexus:latest`
- Model lookup: Ollama `GET /api/tags`
- Generation: Ollama `POST /api/chat`
- Persistent Telegram state: existing `shadow313_data` volume at `/home/shadow313/.shadow313/telegram-state.json`

Override with `TELEGRAM_OLLAMA_URL`, `TELEGRAM_AI_ENDPOINT`, and `TELEGRAM_AI_MODEL`. The container maps `OLLAMA_URL` and `SHADOW313_AI_ENDPOINT` to the Telegram-specific endpoint so an unrelated local-container setting cannot silently redirect `/ask`.

## Windows host setup

1. Ensure the exact model tag exists on the Windows host:

   ```powershell
   ollama pull matarmohamad313/shadow313-nexus:latest
   ollama list
   ```

   If this is a locally built model, create it from the repository's Ollama Modelfile and verify that `ollama list` shows the exact configured tag.

2. Ollama must listen on an interface reachable from Docker Desktop, not only the Windows loopback interface. Configure the Ollama service with:

   ```powershell
   $env:OLLAMA_HOST = "0.0.0.0:11434"
   ```

   Restart Ollama after changing its service environment. Confirm the host API responds:

   ```powershell
   Invoke-RestMethod http://localhost:11434/api/tags
   ```

3. Restrict Windows Defender Firewall access to the Docker Desktop/private network. Do not expose unauthenticated Ollama port 11434 to public networks.

4. Start the Telegram profile:

   ```bash
   docker compose --profile telegram up -d telegram-bot
   docker compose logs --tail=100 telegram-bot
   ```

The bot's `/status` and `/ask` now distinguish an unreachable/timed-out endpoint from a model tag that is not installed. They report the resolved model tag rather than claiming that any responding Ollama endpoint is ready.

## Operational limitation

CI validates the host-gateway network path and model resolution from inside the Telegram container using a local mock Ollama server. It cannot verify the user's live Windows Ollama service. A real end-to-end check still requires the Windows host to be running Ollama with the exact model tag and firewall access restricted to Docker Desktop.
