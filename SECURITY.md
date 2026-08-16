# Security Policy

## Scope

PermitWeave is a local-first policy decision point. It does not execute tools, sandbox processes, manage secrets, or replace authorization at the executor. Security reports should focus on policy bypass, unsafe input handling, receipt leakage or tampering, denial-of-service through unbounded input, and HTTP boundary vulnerabilities.

## Reporting

Please do not open a public issue for a suspected vulnerability. Contact the repository owner through GitHub security advisories or a private channel with a clear description, reproduction steps, affected version, and impact. Do not include real credentials or private data.

## Secure use

Bind the development gateway to localhost unless a separate network and authentication boundary is deployed. Run the actual tool executor with its own least-privilege identity and isolation. Treat policies, requests, and tool metadata as untrusted input. Verify receipt chains when using them as evidence.
