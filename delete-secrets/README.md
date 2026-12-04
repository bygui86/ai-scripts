# Delete K8s Secrets

## description

Script to search and delete all K8s Secrets (kind: Secret) and kustomize `secretGenerator` in the given directory, updating kustomizations accordingly.

- `kind: Secret` documents are removed. A file left with no document is deleted.
- `secretGenerator` is removed from each kustomization. Files referenced by its `files:` and `envs:` are deleted.
- `resources`, `bases`, `patchesStrategicMerge`, `patches[].path` and `patchesJson6902[].path` entries that point at a deleted file are removed from kustomizations.

Requires mikefarah `yq` v4.

## commands

```shell
# helper
./delete-secrets.sh -h
./delete-secrets.sh --help

# dry run
./delete-secrets.sh --dry-run DIR

# run
./delete-secrets.sh DIR
```

## output

One line per action, then a summary:

```text
would delete generator: app/kustomization.yaml#grafana-ini
would delete file: app/grafana.ini <- generator:app/kustomization.yaml#grafana-ini
would delete document: app/mixed.yaml <- secret:s2
would delete file: app/secret.yaml <- secret:s1
would delete entry: app/kustomization.yaml <- secret.yaml
done: 2 secret(s), 1 generator(s), 2 file(s), 1 entry(ies) would be deleted, 0 skipped
reconcile: secrets=2 generators=1 files=2 entries=1
```

- `secret:<name>`: a `kind: Secret` document in the file.
- `generator:<kustomization>#<name>`: a secretGenerator entry. The path is relative to DIR and equals the SOURCE column of `secrets-to-1pass.sh`.
- Files with neither a Secret nor a secretGenerator are not parsed, so they never count as skipped.
- A second run finds nothing to delete.
