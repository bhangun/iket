# Managed client certificate generation cleanup

Iket stores managed CLI client identities as immutable generation directories under:

`~/.iket/certs/contexts/<context>/v-<32 lowercase hexadecimal characters>/`

The CLI retains older generations so operators can roll back a client identity. Cleanup is an explicit local maintenance operation; it does not revoke a certificate or change gateway-side trust.

## Commands

Preview eligible cleanup candidates (the default):

```bash
iket context cert-cleanup
iket context cert-cleanup prod
iket context cert-cleanup prod --keep-last 2
```

Apply the displayed cleanup plan:

```bash
iket context cert-cleanup prod --keep-last 2 --apply
```

- The command is a dry run unless `--apply` is supplied.
- `--keep-last` defaults to `1` and must be at least one.
- The retention count applies to the newest valid, unreferenced generations, ordered by generation-directory modification time.
- A referenced generation is protected even if it is old or invalid.
- Invalid unreferenced generations are eligible for removal.
- Unrelated directory names are ignored.

## Reference protection

Before planning cleanup, Iket checks every saved CLI context. A generation is protected when any context's CA certificate, client certificate, or private-key path points inside that generation directory. A partial reference is enough to protect it.

The active context's generation is therefore protected when its certificate paths point to the generation. Other contexts can also protect a generation shared across profiles.

## Filesystem safety

- Only direct child directories matching `v-<32 lowercase hexadecimal characters>` are considered.
- Symlinked or non-directory generation entries are protected, not traversed.
- The managed root and each existing parent component (`~/.iket`, `certs`, and `contexts`) must be real directories, not symlinks.
- Before each deletion, the CLI reloads the saved context configuration and rechecks references.
- Removal is performed relative to an opened managed-root directory; a child symlink cannot redirect removal outside that root.
- A deletion error is reported as partial cleanup failure. The command reports the number actually removed.

Do not manually rename generations or move them between context directories. Use `iket context cert-generations` to inspect status and references, and `iket context cert-rollback` to activate a retained generation after gateway verification.

## Concurrency and trust boundaries

The CLI rechecks context references immediately before each removal, but filesystem cleanup and config updates are not one cross-process transaction. Avoid running certificate import, rollback, context edits, and cleanup concurrently for the same context.

Cleanup only removes local files. It does not:
- revoke a client certificate at the gateway;
- remove a certificate from a gateway trust store;
- rotate the gateway server certificate or CA;
- prove that a removed identity is no longer trusted remotely.

Keep gateway-side revocation and trust rotation as separate operational procedures.
