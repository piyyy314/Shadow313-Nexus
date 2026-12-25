# Shadow313 NEXUS acceptable-use policy

Last reviewed: 2026-12-01

Shadow313 NEXUS is intended for defensive security engineering, authorized assessment, incident response, and isolated research.

## Authorized use

Users must have written authorization or a clearly documented legal basis before scanning, probing, exploiting, testing, or collecting data from systems they do not own. Define the target scope, permitted techniques, test window, rate limits, and emergency contact before an assessment.

## Prohibited use

Do not use the project to:
- Access, disrupt, degrade, or modify systems without authorization.
- Exfiltrate credentials, personal data, source code, or other information outside the approved scope.
- Deploy persistence, destructive payloads, ransomware, or uncontrolled denial-of-service activity.
- Evade monitoring or conceal activity where the engagement rules do not explicitly authorize the technique.
- Execute response, containment, account, firewall, or restore actions without explicit operator approval and the required integration permissions.

## Safe operation

- Use isolated labs and synthetic data for development and demonstrations.
- Keep destructive response actions in dry-run mode until an authorized adapter, approval gate, rollback plan, and audit trail are verified.
- Treat scanner failures, unavailable dependencies, rate limits, and incomplete feeds as unknown/incomplete outcomes, never as a clean result.
- Do not submit confidential assessment data to cloud AI or external services unless the data owner has approved that transfer.
- Protect API keys, session encryption keys, signing keys, and incident records using supported secret-management controls.
- Review generated commands and playbooks before execution.

## Data handling

Collect only data required by the authorized scope. Restrict access, encrypt sensitive records, define retention periods, and securely dispose of data when the engagement ends. The default SessionStore writes plaintext JSON; use the encrypted session implementation when sensitive artifacts must be protected at rest.

## Disclosure and reporting

Report suspected vulnerabilities in Shadow313 NEXUS privately to the maintainers with reproduction steps, impact, affected versions, and suggested remediation. Do not publish exploit details before affected users have had a reasonable opportunity to remediate.

## Limitations

The presence of a scanner, detector, playbook, cryptographic library, or test does not guarantee detection, exploitability, FIPS certification, or production readiness. Verify behavior in a controlled environment and review the specific implementation and dependency versions before relying on it.
