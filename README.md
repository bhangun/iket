# Iket API Gateway

Iket is an extensible API gateway written in Go. It provides request routing and proxying, policy and authentication plugins, secure remote administration, configuration lifecycle tooling, and operational telemetry.

Iket is an independent gateway. Integrations with Andalus, Wayang, and other platforms use explicit protocols and remain optional; the gateway core does not depend on those products.

## Start here

- [Documentation index](docs/README.md)
- [Installation and deployment](docs/INSTALL.md)
- [CLI command reference](docs/CLI_COMMANDS.md)
- [Management API specification](docs/API_SPECIFICATION.md)
- [Management API integration](docs/MANAGEMENT_API_INTEGRATION.md)
- [Production operations](docs/README-PRODUCTION.md)
- [Security: secure bootstrap](docs/security/secure-bootstrap.md)
- [Security: management RBAC](docs/security/management-rbac.md)
- [Security: route permissions](docs/security/management-route-permissions.md)
- [Security: certificate enrollment](docs/security/enrollment-hardening.md)
- [Architecture: management runtime contract](docs/architecture/management-runtime-contract.md)
- [Runtime telemetry contract](docs/telemetry-runtime-contract.md)

## Quick start

Install the released binaries using the installer (Linux/macOS):

```bash
export IKET_ADMIN_PASSWORD="$(openssl rand -base64 32)"
curl -fsSL https://raw.githubusercontent.com/andalus-ai/iket/main/scripts/install.sh | bash
unset IKET_ADMIN_PASSWORD
```

A full installation requires a unique bootstrap password of at least 16 characters. The installer refuses missing or weak values, keeps generated configuration files private, and verifies downloaded release binaries against `SHA256SUMS`. For CLI-only installs, use `--cli-only`; this mode does not create a gateway administrator account. Windows users should download the matching CLI and server `.exe` assets from [GitHub Releases](https://github.com/andalus-ai/iket/releases). See the [installation guide](docs/INSTALL.md) for platform and manual installation details.

For a local host installation, start the server and follow the CLI setup flow:

```bash
curl -fsSL https://raw.githubusercontent.com/bhangun/iket/main/scripts/install.sh | bash
iket update status
iket server run
iket migrate
iket setup
iket gateway status
```

For a Docker deployment, generate the deployment scaffold and run its health checks:

```bash
iket server init --mode docker --output ./iket-deployment
cd ./iket-deployment
docker compose up -d
iket server doctor --mode docker --output .
```

- [Documentation home](https://iket-gateway.github.io/docs/)
- [Installation Guide](https://iket-gateway.github.io/docs/install/)
- [CLI Command Reference](https://iket-gateway.github.io/docs/cli-commands/)
- [API Key Management](https://iket-gateway.github.io/docs/api-key-management/)
- [Plugin Quickstart](https://iket-gateway.github.io/docs/plugin-quickstart/)
- [Config Storage](https://iket-gateway.github.io/docs/config-storage/)
- [Identity Federation & Advanced Auth Roadmap](https://iket-gateway.github.io/docs/identity-federation/)
- [Editions & Capabilities](https://iket-gateway.github.io/docs/editions/)
- [API Reference](https://iket-gateway.github.io/docs/api-specification/)
- [Contributing to Iket](https://iket-gateway.github.io/docs/contributing/)

Before exposing management access, configure strong credentials and verified client certificates. Generated bootstrap configuration uses environment-variable references; see [Secure bootstrap](docs/security/secure-bootstrap.md). Do not use example credentials in production.

## Repository and releases

- Repository: https://github.com/andalus-ai/iket
- Releases: https://github.com/andalus-ai/iket/releases
- Project website: https://iket-gateway.github.io
- License: Apache-2.0

## Contributing

Read [AGENTS.md](AGENTS.md) for engineering constraints and [AGENT.md](AGENT.md) for repository-specific architecture, operational defaults, and validation workflows. Keep implementation, configuration scaffolds, tests, CLI help, and documentation aligned when changing behavior.
