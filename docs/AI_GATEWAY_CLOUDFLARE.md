# Shadow313 NEXUS — Cloudflare AI Gateway

The FastAPI `/api/chat` endpoint calls the configured `shadow313.core.ai_engine.AIEngine`.
When the backend is set to `gateway`, it uses Cloudflare's account-scoped OpenAI-compatible AI Gateway REST endpoint. It does not silently fall back to Vercel or to an unrelated provider.

## Backend runtime configuration

Set these values in the environment of the machine/container running FastAPI. Do not put secret values in Git, HTML, browser JavaScript, or the Cloudflare Pages public build.

| Variable | Purpose |
|---|---|
| `SHADOW313_API_KEY` | FastAPI service credential; use a unique random value of at least 32 characters. |
| `AI_GATEWAY_ENDPOINT` | `https://api.cloudflare.com/client/v4/accounts/<account_id>/ai/v1` |
| `AI_GATEWAY_ID` | Optional for third-party models using the automatically created `default` gateway. Required for Workers AI models whose IDs begin with `@cf/`; use `default` or an existing gateway ID. |
| `AI_GATEWAY_API_KEY` | Cloudflare API token. For REST inference, `Workers AI Read` works with or without the gateway header; account-wide `AI Gateway Run` or `Individual AI Gateway Run` works when `AI_GATEWAY_ID` is sent. `AI Gateway Read/Edit` are management permissions. |
| `AI_GATEWAY_MODEL` | Optional model override; when set, it takes precedence over `SHADOW313_AI_MODEL` and `shadow313.ai.model`. Use `provider/model` for third-party models or `@cf/...` for Workers AI. |

The selected model is sent in the OpenAI-compatible chat-completions request. The previous local Ollama default `mistral:7b` is not silently treated as a Cloudflare model; set `AI_GATEWAY_MODEL`, `SHADOW313_AI_MODEL`, or `shadow313.ai.model` to a supported model.

For the account-scoped REST endpoint, requests are sent to `/ai/v1/chat/completions` with `Authorization: Bearer <Cloudflare API token>`. Third-party provider requests can omit `cf-aig-gateway-id` and use the automatically created `default` gateway; include the header to select a named gateway. Workers AI (`@cf/...`) requests must include the header. If the gateway uses stored provider keys or Unified Billing, configure that in Cloudflare; do not place provider credentials in client-side code.

## Cloudflare Pages → FastAPI boundary

Set these as Cloudflare Pages server-side secrets/variables for the Pages Function:

- `SHADOW313_BACKEND_URL`: HTTPS origin of the FastAPI service.
- `SHADOW313_BACKEND_API_KEY`: same service credential as `SHADOW313_API_KEY`.
- `SHADOW313_CLIENT_API_KEY`: a separate client credential. It must not equal the backend credential.

The Pages Function authenticates the client, enforces route/method and body-size limits, then forwards only the backend credential to FastAPI. The browser never receives the backend credential or the Cloudflare AI Gateway token.

The FastAPI runtime must separately set `SHADOW313_AI_BACKEND=gateway` and receive `AI_GATEWAY_ENDPOINT`, `AI_GATEWAY_API_KEY`, and a supported `AI_GATEWAY_MODEL` (or `SHADOW313_AI_MODEL`). `AI_GATEWAY_ID` is optional for third-party models routed through `default`, but required for Workers AI models. Configuring the Pages secrets alone does not configure model inference.

## Health and failure semantics

- `GET /api/health` checks the FastAPI service boundary; it does not prove that model inference works.
- `POST /api/chat` checks that the selected AI backend is configured and available before making an inference request.
- Missing endpoint, token, or unsupported model must remain unavailable. A missing gateway ID is unavailable only for Workers AI (`@cf/...`) models; do not report successful inference based on a static-site health response.
- No production deployment is implied by code changes in this document.

## References

- [Cloudflare AI Gateway REST API](https://developers.cloudflare.com/ai-gateway/usage/rest-api/)
- [Cloudflare AI Gateway OpenAI-compatible provider endpoint](https://developers.cloudflare.com/ai-gateway/usage/providers/openai/)
