# Shadow313 NEXUS — Cloudflare AI Gateway

The FastAPI `/api/chat` endpoint calls the configured `shadow313.core.ai_engine.AIEngine`.
When the backend is set to `gateway`, it uses Cloudflare's account-scoped OpenAI-compatible AI Gateway REST endpoint. It does not silently fall back to Vercel or to an unrelated provider.

## Backend runtime configuration

Set these values in the environment of the machine/container running FastAPI. Do not put secret values in Git, HTML, browser JavaScript, or the Cloudflare Pages public build.

| Variable | Purpose |
|---|---|
| `SHADOW313_API_KEY` | FastAPI service credential; use a unique random value of at least 32 characters. |
| `AI_GATEWAY_ENDPOINT` | `https://api.cloudflare.com/client/v4/accounts/<account_id>/ai/v1` |
| `AI_GATEWAY_ID` | Cloudflare AI Gateway identifier used by the `cf-aig-gateway-id` request header. |
| `AI_GATEWAY_API_KEY` | Dedicated Cloudflare API token with the required AI Gateway Run permission (or the documented Workers AI read permission). |
| `AI_GATEWAY_MODEL` | Model identifier supported by the selected Cloudflare endpoint, such as a provider/model identifier or a `@cf/...` model. |

The selected model is sent in the OpenAI-compatible chat-completions request. The previous local Ollama default `mistral:7b` is not silently treated as a Cloudflare model; set `AI_GATEWAY_MODEL` or the `shadow313.ai.model` configuration to a model supported by the account.

For the account-scoped REST endpoint, requests are sent to `/ai/v1/chat/completions` with `Authorization: Bearer <Cloudflare API token>` and `cf-aig-gateway-id: <gateway id>`. If the gateway uses stored provider keys or Unified Billing, configure that in Cloudflare; do not place provider credentials in client-side code.

## Cloudflare Pages → FastAPI boundary

Set these as Cloudflare Pages server-side secrets/variables for the Pages Function:

- `SHADOW313_BACKEND_URL`: HTTPS origin of the FastAPI service.
- `SHADOW313_BACKEND_API_KEY`: same service credential as `SHADOW313_API_KEY`.
- `SHADOW313_CLIENT_API_KEY`: a separate client credential. It must not equal the backend credential.

The Pages Function authenticates the client, enforces route/method and body-size limits, then forwards only the backend credential to FastAPI. The browser never receives the backend credential or the Cloudflare AI Gateway token.

The FastAPI runtime must separately receive `AI_GATEWAY_ENDPOINT`, `AI_GATEWAY_ID`, `AI_GATEWAY_API_KEY`, and a supported model. Configuring the Pages secrets alone does not configure model inference.

## Health and failure semantics

- `GET /api/health` checks the FastAPI service boundary; it does not prove that model inference works.
- `POST /api/chat` checks that the selected AI backend is configured and available before making an inference request.
- Missing endpoint, gateway ID, token, or unsupported model must remain unavailable; do not report successful inference based on a static-site health response.
- No production deployment is implied by code changes in this document.

## References

- [Cloudflare AI Gateway REST API](https://developers.cloudflare.com/ai-gateway/usage/rest-api/)
- [Cloudflare AI Gateway OpenAI-compatible provider endpoint](https://developers.cloudflare.com/ai-gateway/usage/providers/openai/)
