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
