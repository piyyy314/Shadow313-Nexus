# Telegram bot with Windows-host Ollama

The Telegram container can use Ollama running on the Windows host through Docker Desktop's
`host.docker.internal` gateway. The host URL is applied only when
`SHADOW313_AI_BACKEND=ollama`; cloud backends do not inherit the Ollama host URL.

## 1. Configure the Windows firewall first

Before changing Ollama to listen beyond loopback, identify the Docker Desktop/WSL2 source
subnet on this machine:

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.InterfaceAlias -match 'WSL|Docker' } |
  Format-Table InterfaceAlias,IPAddress,PrefixLength
```

Set the variable below to the verified Docker Desktop source CIDR. Do not use `Any` or a
public network range:

```powershell
$dockerSubnet = "REPLACE-WITH-VERIFIED-DOCKER-DESKTOP-CIDR"
New-NetFirewallRule -DisplayName "Shadow313 Ollama from Docker Desktop" `
  -Direction Inbound -Action Allow -Protocol TCP -LocalPort 11434 `
  -RemoteAddress $dockerSubnet -Profile Private
```

Confirm the rule is limited to the Docker Desktop subnet and Private profile. Keep inbound
traffic on the Public profile blocked; Ollama's HTTP API does not provide authentication.

## 2. Configure Ollama persistently

For the interactive Ollama application, persist the listener setting for the Windows user,
then fully exit and relaunch Ollama:

```powershell
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "0.0.0.0:11434", "User")
```

If Ollama runs as a Windows service under another account, configure the variable for that
service account before restarting the service. Alternatively, run `ollama serve` from the
same PowerShell session after setting:

```powershell
$env:OLLAMA_HOST = "0.0.0.0:11434"
ollama serve
```

Verify the host API locally:

```powershell
Invoke-RestMethod http://localhost:11434/api/tags
```

## 3. Configure the backend

For Windows-host Ollama:

```dotenv
SHADOW313_AI_BACKEND=ollama
HOST_OLLAMA_URL=http://host.docker.internal:11434
```

Leave `SHADOW313_AI_ENDPOINT` unset unless you intentionally use a custom endpoint.
For the Vercel AI Gateway, use `SHADOW313_AI_BACKEND=gateway`, set
`AI_GATEWAY_API_KEY` and the provider model in `SHADOW313_AI_MODEL`; the host Ollama URL
will not be used for that backend.

## 4. Start the Telegram bot

```bash
docker compose --profile telegram up -d telegram-bot
docker compose logs --tail=100 telegram-bot
```

The API service starts independently of the local `ollama-init` model pull. Telegram alert
polling therefore does not wait for the container model store; AI commands run in background
workers so a slow provider request cannot stall alert delivery.
