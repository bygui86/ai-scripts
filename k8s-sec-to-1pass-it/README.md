# Migrate K8s Secrets to 1Password items

## description

Script to search all K8s Secrets (kind: Secret) in the given directory and migrate them to 1Password.

## commands

### generic

```shell
# helper
./k8s-sec-to-1pass-it.sh -h
./k8s-sec-to-1pass-it.sh --help

export OP_ACCOUNT=5OUOHUGVGFAG5OJ55TZCKLTQ2M
export OP_VAULT=gke-cicd-plt

# dry run
./k8s-sec-to-1pass-it.sh --dry-run DIR

# run
./k8s-sec-to-1pass-it.sh DIR

# run importing ssh keys
./k8s-sec-to-1pass-it.sh --import-ssh-key DIR

# debug
./k8s-sec-to-1pass-it.sh --debug DIR

# store output
## results only
./k8s-sec-to-1pass-it.sh --debug DIR > k8s-sec-to-1pass-it_results.log
## complete
./k8s-sec-to-1pass-it.sh --debug DIR > k8s-sec-to-1pass-it_complete.log 2>&1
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
./k8s-sec-to-1pass-it_plt-gitops.sh -h
./k8s-sec-to-1pass-it_plt-gitops.sh --help

export OP_ACCOUNT=5OUOHUGVGFAG5OJ55TZCKLTQ2M
export OP_VAULT_DEFAULT=gke-noenv-plt
export OP_VAULT_CICD=gke-cicd-plt
export OP_VAULT_PROD=gke-prod-plt
export OP_VAULT_TEST=gke-test-plt

# dry run
./k8s-sec-to-1pass-it_plt-gitops.sh --dry-run DIR

# run
./k8s-sec-to-1pass-it_plt-gitops.sh DIR

# run importing ssh keys
./k8s-sec-to-1pass-it_plt-gitops.sh --import-ssh-key DIR

# debug
./k8s-sec-to-1pass-it_plt-gitops.sh --debug DIR

# store output
## results only
./k8s-sec-to-1pass-it_plt-gitops.sh --debug DIR > k8s-sec-to-1pass-it_plt-gitops_results.log
## complete
./k8s-sec-to-1pass-it_plt-gitops.sh --debug DIR > k8s-sec-to-1pass-it_plt-gitops_complete.log 2>&1
```
