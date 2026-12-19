# Security Policy

specfence's whole purpose is limiting agent blast radius, so security reports get priority over everything else.

## Reporting

- Do **not** open public issues for vulnerabilities.
- Report privately through GitHub: the repository's **Security** tab, then **Report a vulnerability**.
- Expect acknowledgement within 72 hours.

## Supported versions

specfence is pre-1.0: fixes land on the latest 0.x release only.

## Scope of interest

- Policy-engine bypasses: a call the policy doesn't allow reaching the upstream.
- Credential leakage into tool schemas, results or audit logs.
- Audit-log tampering or omission that `specfence verify` doesn't catch.
- Environment-pinning bypasses: a call reaching a host other than the pinned one.
- Hostile OpenAPI documents: text that reaches the model despite sanitization, or `$ref`s that read outside the spec's folder or origin.

`npm run evals` runs the containment scenarios these reports usually extend. A failing scenario is the best report.
