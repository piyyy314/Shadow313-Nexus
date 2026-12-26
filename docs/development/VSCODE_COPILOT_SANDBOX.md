# VS Code and GitHub Copilot sandbox setup

This repository targets the current **Copilot harness**. The deprecated **Local harness** has separate behavior and is scheduled for removal; do not use legacy Local-harness settings as the fix for Copilot sessions.

## Workspace configuration

The workspace provides:

- `.vscode/settings.json`: enables sandboxing by default for new Copilot sessions, prevents automatic unsandboxed-command fallback, and retains network access needed by GitHub/Copilot workflows.
- `.vscode/extensions.json`: recommends GitHub Copilot, Copilot Chat, and Remote - WSL.
- `.github/agents/shadow313-engineer.agent.md`: repository engineering agent.
- `.github/copilot-instructions.md` and `skills/shadow313-nexus-engineer/SKILL.md`: existing repository instructions and detailed workflow.

Workspace settings do not repair an already-running session. In the affected session, select the **Copilot** harness, open the permissions picker, turn **Sandbox** on, and run:

```text
/sandbox policy
```

Inspect the execution machine, sandbox state, accessible paths, and network policy. The effective report is authoritative; workspace settings alone do not prove that sandboxing is active. If the toggle is unavailable or locked, check platform support and organization-managed policy.

## Identify where commands execute

In a VS Code terminal, run:

```powershell
wsl.exe --list --verbose
code --version
code --list-extensions --show-versions
```

If the session runs on Windows, Windows prerequisites apply. If it runs in WSL or a remote Agent Host, install and validate prerequisites on that execution host, not merely on the desktop displaying VS Code.

## Windows host

Windows sandboxing is experimental and requires Windows 11 with BaseContainer support and the minimum OS update for the installed release. Check `winver` and Windows Update. The currently documented minimums are:

- Windows 11 25H2: KB5124010, build 26200.9550 or later.
- Windows 11 26H1: KB5124006, build 28000.3086 or later.

If the required feature/update is absent, use a supported glibc-based WSL2 execution environment rather than disabling the sandbox. Do not assume that having WSL installed means the Copilot session is executing inside WSL.

## WSL2 host

WSL1 is not supported for the Linux sandbox. Use a glibc-based WSL2 distribution (for example Ubuntu or Debian). In the exact distribution used by the Copilot session, inspect prerequisites:

```bash
uname -a
cat /etc/os-release
command -v bwrap && bwrap --version
command -v slirp4netns && slirp4netns --version
unshare --version
iptables --version
```

On Debian/Ubuntu, install the documented dependencies if missing:

```bash
sudo apt-get update
sudo apt-get install -y bubblewrap slirp4netns util-linux iptables
```

### Kali Linux on WSL2

Kali is a glibc-based, apt-managed distribution, so the Debian/Ubuntu package names above are the relevant starting point when the Copilot execution host is Kali under WSL2. Confirm that the session is actually running in the Kali WSL2 distribution; installing packages in Windows or in a different WSL distribution does not repair the active host.

Run these checks as the same unprivileged Linux user that runs the Copilot Agent Host:

```bash
cat /etc/os-release
ldd --version
bwrap --version
slirp4netns --version
unshare --help | grep -E -- '--map-current-user|--keep-caps'
nsenter --version
iptables --version
ip6tables --version
iptables-restore --version
ip6tables-restore --version
ls -l /dev/net/tun
unshare --user --map-current-user --net true
```

The final `unshare` check must succeed without `sudo`; it verifies that the unprivileged user and network namespaces needed by the sandbox can be created. If it fails, do not disable sandboxing or run Copilot as root. Use the VS Code sandbox Repair action if available, or have the WSL host administrator enable the required namespace and `/dev/net/tun` support. Reconnect the Kali WSL2 host, start a new Copilot session, and run `/sandbox policy` again.

Then fully restart the affected VS Code remote session / Agent Host and start a new Copilot session. Re-run `/sandbox policy`.

Alpine and other musl-based distributions are not supported for sandboxed shell execution. WSL containers and Apple containers have separate limitations; do not assume this WSL2 host procedure applies inside a Dev Container.

## Network and filesystem troubleshooting

- The workspace sandbox setting keeps outbound network access enabled because Copilot/GitHub workflows need it. This is not an allowlist. If tighter egress is required, configure explicit allowed domains only after identifying every required endpoint.
- Windows proxy, domain restrictions, and credential masking require local-network access to remain enabled for the local proxy listener. Disabling it can prevent sandboxed commands from launching.
- Prefer session/workspace-scoped path approvals and the narrowest read/write path needed. Do not grant an entire user profile or drive merely to fix one blocked file.
- Keep `chat.agent.sandbox.allowUnsandboxedCommands` false in this workspace. Do not approve running outside the sandbox as a routine workaround.
- A command approval is not a sandbox bypass; an unsandboxed-command prompt removes OS-level restrictions for that operation.
- MCP and language servers managed by the Copilot session are sandboxed by the corresponding settings. Independently started servers are outside that control.

## Migrate chat participants

Chat participants, including extension-provided `@participant` integrations, are deprecated and are not supported by the Copilot harness. There is no automatic conversion of an installed participant.

For each participant, identify its publisher and supported replacement:

1. Agent plugin for packaged skills and MCP server.
2. MCP server/tools for external data and actions.
3. MCP App for interactive UI.
4. VS Code extension tools when live editor context or VS Code APIs are required.
5. Attach relevant files, logs, or terminal output when the old participant only answered questions about user-provided context.

Do not merely remove the `@` prefix. That does not grant access to the participant's private service or implementation. Do not add untrusted MCP servers or copy credentials into repository configuration. Keep user-specific server credentials outside version control.

## Recovery checklist

- [ ] Confirm VS Code is updated and Copilot + Copilot Chat extensions are installed and enabled.
- [ ] Confirm the session uses the Copilot harness, not the deprecated Local harness.
- [ ] Confirm the actual execution host (Windows / WSL2 / remote).
- [ ] Confirm platform prerequisites on that host.
- [ ] Turn Sandbox on in the affected session's permissions picker.
- [ ] Run `/sandbox policy` and save the redacted report with the issue.
- [ ] If WSL2, install missing packages in the correct distro and reconnect.
- [ ] Check proxy, local-network, domain, and path restrictions without broadly disabling controls.
- [ ] Replace each deprecated participant with a supported plugin/MCP/extension tool.
- [ ] Start a fresh Copilot session and verify a harmless read-only command and a scoped workspace write.
- [ ] Confirm no secret values appear in settings, MCP config, terminal output, or logs.

## Evidence and support bundle

When troubleshooting remains unresolved, collect the following (redact tokens, usernames, private paths, hostnames, and internal URLs where appropriate):

- VS Code version and Copilot/Copilot Chat extension versions.
- Session harness and execution host.
- The complete `/sandbox policy` report after redaction.
- Exact error text and whether it occurs before or after command execution.
- For WSL2: `wsl.exe --list --verbose`, distro name/version, and prerequisite command results.

Do not share API keys, GitHub tokens, cookies, private keys, populated `.env` files, or unredacted environment dumps.
