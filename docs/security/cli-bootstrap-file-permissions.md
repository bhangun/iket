# CLI bootstrap file permissions

Iket's CLI bootstrap writes configuration files and preserves replaced files as timestamped backups.

## Secret-bearing files

- Generated `config.yaml` files are created with owner-only read/write permissions (`0600`).
- Timestamped backups of replaced configuration files are also created with `0600`, because an existing configuration may contain database credentials, API keys, or authentication secrets.
- Service and Docker Compose scaffold files remain `0644`; the generated templates contain environment-variable references rather than resolved secret values.

The restrictive mode is applied when Iket creates or rewrites a scaffold file. Iket does not silently chmod an existing user-managed configuration file when it is left untouched. Operators should review permissions on pre-existing files and enforce their deployment's ownership and access policy.

## Operational guidance

- Keep the configuration directory writable only by the Iket deployment operator.
- Do not commit populated configuration files or timestamped backups to source control.
- Supply credentials through a secret manager or protected environment rather than placing literal secrets in shared configuration files.
- On Unix-like systems, verify with `stat -f '%Lp %N' config/config.yaml` (macOS) or `stat -c '%a %n' config/config.yaml` (Linux).

The file mode is subject to the process umask, which can make permissions more restrictive; it must not make them more permissive than the requested mode.
