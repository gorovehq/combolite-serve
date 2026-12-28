# 0014 — ABI 0.5: key-value pairs are rows of a core table

- **Status:** Accepted (owner)
- **Date:** 2026-12-27
- **Issues:** gorovehq/combolite-serve#24 (keys that are not UTF-8), #25 (lost writes)

## Context

Up to ABI 0.4, a pair was a core document whose summary held the key, and each handle kept its own
list of keys. Nothing in the file made a key unique, so two handles that added the same new key
stored it twice, and one acknowledged write became invisible (#25). A summary also has to be UTF-8,
so other keys were refused (#24).

## Decision

1. **One core table per namespace.** Columns `digest` (SHA-256 of the key, primary key), `key` and
   `value`, all binary; no history is kept. The core's unique index refuses a second row for a key,
   whichever process adds it, and the write is then retried here. The digest is indexed because the
   core's index can't hold every key of 512 bytes. The stored key is compared in full on every read.
2. **Handles keep no list of keys.** Every call looks its key up in the table.
3. **Reads may lag, writes never do.** `cdbs_store_refresh` brings a handle up to date. A handle that
   only reads has no upper limit on its lag otherwise.
4. **Old stores are refused, then copied on request.** Opening one gives `CDBS_E_OLD_LAYOUT`.
   `cdbs_store_migrate` copies a namespace into a new file. It builds the copy in a temporary folder
   beside the destination, reopens it, compares every pair, and only then gives it its name, with a
   hard link, which can't replace an existing file.
5. **Duplicate keys stop a migration.** Each value was an acknowledged write, and nothing says which
   one the application wants. The caller sees them all, and may choose the one ABI 0.4 returned.

## Consequences

- ABI 0.4 and 0.5 can't use each other's namespaces. Both refuse them, and change nothing.
- The number of keys is no longer limited to 4,096 per handle.
- `cdbs_kv_count` reads the whole namespace and takes a snapshot, which `cdbs_kv_key_at` reads.
- Migrating needs disk space for both files, and every program must stop using the old one. Its data
  isn't changed, but opening it does the core's bookkeeping, so the file's bytes are.
- On a file system without hard links, the last step is a check followed by a rename. Another program
  that creates the destination in between would then be overwritten.

## Checked by

`tests/test_kv_shared.c`, `tests/test_kv_layout.c`, `tests/test_kv_migrate.c` (which also ends the
process at every step of a migration) and `python/tests/test_migrate.py`, on a store that the ABI 0.4
library wrote. Power loss is not tested.
