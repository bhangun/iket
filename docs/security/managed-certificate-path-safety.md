# Managed client certificate path safety

Managed CLI client identities are stored below:

`~/.iket/certs/contexts/<context>/`

Before creating or publishing a generation, the CLI now walks each managed path component below the user's home directory with `Lstat`. It creates missing components one at a time, rejects symlinks and non-directory entries, and restricts each managed directory to mode `0700`.

This closes a path-redirection gap where `MkdirAll` could follow a pre-existing symlink in `.iket`, `certs`, or `contexts` and publish a private client key outside the intended managed directory.

The home directory itself is treated as the trusted starting point. This check is not a general defense against a hostile process concurrently replacing path components after validation; filesystem-level adversarial race resistance requires directory-handle-relative creation and publication throughout the operation.

The existing generation validation, immutable generation naming, atomic directory rename, and private-key mode `0600` remain in place.
