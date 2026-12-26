# Plugin Trust and Safe Execution

Plugins extend the toolkit, but installing or running an extension creates a trust boundary. Treat third-party and locally authored plugins as untrusted until they have been reviewed.

## Review before use

- Confirm the plugin's source, maintainer, version, and integrity.
- Review its manifest, dependencies, requested permissions, and network behavior.
- Check what files, environment variables, credentials, and host resources it can access.
- Prefer signed and version-pinned artifacts where the product supports verification.
- Test in an isolated environment with synthetic data before enabling it in a sensitive workflow.

## Least privilege

Grant only the permissions required for the task. Do not pass production credentials, private keys, session cookies, or unrestricted host access into plugin execution. Keep network access disabled unless the plugin's documented purpose requires it and the destination is approved.

## Execution safeguards

Use bounded input and output, timeouts, resource limits, and an isolated execution environment where supported. Reject malformed manifests and unsupported plugin types. A sandbox reduces risk but does not prove that code is harmless or provide a formal security guarantee.

## Operator responsibility

Review generated commands and actions before execution. Require explicit approval for destructive, privileged, or externally visible operations. Keep an audit trail of plugin versions and actions, and remove extensions that are no longer needed.

The presence of a signature, sandbox, or security test does not guarantee that a plugin is safe. Review the implementation and the environment in which it runs.
