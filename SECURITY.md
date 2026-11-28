# Security policy

## Supported versions

The `0.1.x` line is the only supported line during the alpha. Security fixes will be made on a best-effort basis while the project is under active development.

## Reporting a vulnerability

Please do not open a public issue for an undisclosed vulnerability. Use GitHub's **Report a vulnerability** feature on this repository to send a private advisory, including affected version, reproduction steps, impact, and any proposed fix. If private vulnerability reporting is unavailable, contact the maintainer through the email address listed on the GitHub profile and include `agentproof-cloud security report` in the subject.

Do not include real credentials, customer data, or production infrastructure details in a report.

## Security boundaries

AgentProof Cloud is a local static-analysis tool. It does not authenticate to cloud providers or execute infrastructure. It is not a substitute for provider-native controls, policy review, runtime monitoring, or a qualified security assessment. Please report scanner vulnerabilities separately from false positives and rule-coverage requests.
