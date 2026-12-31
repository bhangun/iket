# CLI configuration file safety

The Iket CLI stores context profiles in `~/.iket/cli-config.yaml`.

## Write behavior

CLI configuration updates are published atomically:

1. Serialize the complete YAML document in memory.
2. Create a temporary file in the same directory as the destination.
3. Restrict the temporary file to mode `0600`, write all bytes, and sync it.
4. Close the temporary file and rename it over the destination.
5. Sync the containing directory where supported by the operating system/filesystem.

The config directory is created with mode `0700` and its permissions are restricted to `0700` on save. The final config file is always published with mode `0600`, including when replacing a file that previously had broader permissions.

## Path validation

- The `.iket` config directory must be a real directory, not a symlink.
- The `cli-config.yaml` destination must be a regular file, not a symlink or special file.
- Loading reports filesystem read errors rather than silently treating them as an absent configuration.
- A missing config file remains a supported first-run state.

## Guarantees and limitations

A process interruption before the final rename leaves the previous config file intact; an interruption after rename leaves the new complete file visible. A same-directory rename avoids exposing a partially written YAML document.

Context mutations use a persistent cli-config.yaml.lock advisory lock and perform the read, mutation, and atomic write while holding it. Unix-like systems use flock; Windows uses LockFileEx. The lock file is stored beside the config, restricted to 0600, and is intentionally retained so processes always coordinate on the same lock file.

All CLI read/modify/write workflows must use updateCLIConfig or withCLIConfigLock. Do not hold the lock during network calls or other slow work; instead perform external verification first and revalidate the relevant state inside the transaction before committing. Direct calls to saveCLIConfig remain suitable for initialization/tests and code that already owns the lock, but they do not independently merge concurrent changes. External programs that edit the YAML file without honoring the lock are outside this coordination contract.

The lock is advisory and protects cooperating Iket CLI processes. Filesystem path checks are path-based and do not eliminate hostile concurrent symlink replacement races. Network filesystems must provide reliable advisory locking for the guarantee to hold.

Directory syncing depends on filesystem and operating-system support. Errors are returned rather than silently ignored.
