# Anonymise K8s Secrets

## description

Script to search and anonymise all K8s Secrets (kind: Secret) in the given directory.

## commands

```shell
# helper
./anonymise-secrets.sh -h
./anonymise-secrets.sh --help

# dry run
./anonymise-secrets.sh --dry-run DIR

# run
./anonymise-secrets.sh DIR
```

## output

One line per file, with the secrets it belongs to, then a summary:

```text
would anonymise: DIR/app/secret.yaml <- secret:creds
would anonymise: DIR/app/grafana.ini <- generator:app/kustomization.yaml#grafana-ini
done: 2 file(s) would be anonymised, 0 skipped
reconcile: files=2 secrets=1 generators=1
```

- `secret:<name>`: a `kind: Secret` document in the file.
- `generator:<kustomization>#<name>`: a secretGenerator entry. The path is relative to DIR and equals the SOURCE column of `secrets-to-1pass.sh`.
- `reconcile: files=N` is comparable with `Reconciliation: source files=N` of `secrets-to-1pass.sh`, when both run on the same DIR before anonymising.
- Files with neither a Secret nor a secretGenerator are not parsed, so they never count as skipped.
