# Migrate K8s Secrets to 1Password

## description

Script to search all K8s Secrets (kind: Secret) in the given directory and migrate them to 1Password.

## commands

### generic

```shell
# helper
./secrets-to-1pass.sh -h
./secrets-to-1pass.sh --help

export OP_ACCOUNT=5OUOHUGVGFAG5OJ55TZCKLTQ2M
export OP_VAULT=gke-cicd-plt

# dry run
./secrets-to-1pass.sh --dry-run DIR

# run
./secrets-to-1pass.sh DIR

# run importing ssh keys
./secrets-to-1pass.sh --import-ssh-key DIR

# debug
./secrets-to-1pass.sh --debug DIR

# store output
## results only
./secrets-to-1pass.sh --debug DIR > secrets-to-1pass_results.log
## complete
./secrets-to-1pass.sh --debug DIR > secrets-to-1pass_complete.log 2>&1
```

### categories and reconciliation

- PGP key blocks become a Document item (the key is the attached file).
- JSON values (e.g. service-account keys) become a Secure Note.
- SSH Key items are only for PEM private keys that start the value.
- The `Reconciliation:` line under `Totals:` counts source files holding data and items. The file count is comparable with `files=` of `anonymise-secrets.sh` on the same DIR. Items are higher when a file holds several secrets.
- Files with neither a Secret nor a secretGenerator are not parsed, so no PARSE_ERROR rows for them.

### plt-gitops specific

```shell
# helper
./secrets-to-1pass_plt-gitops.sh -h
./secrets-to-1pass_plt-gitops.sh --help

export OP_ACCOUNT=5OUOHUGVGFAG5OJ55TZCKLTQ2M
export OP_VAULT_DEFAULT=gke-noenv-plt
export OP_VAULT_CICD=gke-cicd-plt
export OP_VAULT_PROD=gke-prod-plt
export OP_VAULT_TEST=gke-test-plt

# dry run
./secrets-to-1pass_plt-gitops.sh --dry-run DIR

# run
./secrets-to-1pass_plt-gitops.sh DIR

# run importing ssh keys
./secrets-to-1pass_plt-gitops.sh --import-ssh-key DIR

# debug
./secrets-to-1pass_plt-gitops.sh --debug DIR

# store output
## results only
./secrets-to-1pass_plt-gitops.sh --debug DIR > secrets-to-1pass_plt-gitops_results.log
## complete
./secrets-to-1pass_plt-gitops.sh --debug DIR > secrets-to-1pass_plt-gitops_complete.log 2>&1
```
