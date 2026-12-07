# Convert K8s Secrets to ESO ExternalSecrets

## description

Finds every K8s Secret (`kind: Secret` manifests and Kustomize `secretGenerator` entries) in the given directory.
Writes one External Secrets Operator `ExternalSecret` (`external-secrets.io/v1`) per Secret, backed by a `ClusterSecretStore`.
`remoteRef.key` is `<secret name>/<key>` (1Password item/field).
Updates `kustomization.yaml` in the same directory, keeps the original Secret files, never commits.
Rules: see [prompt.md](prompt.md) and the header of [main.go](main.go).

Files mixing Secrets with other kinds are converted, but their `kustomization.yaml` is left alone and reported.
`kubernetes.io/service-account-token` Secrets are skipped and reported.
Existing ExternalSecret files are never overwritten, so reruns are safe.
Any unreadable or unwritable file stops the run before anything is written.

## build

```shell
go build -o k8s-sec-to-eso-es .
```

## commands

```shell
# helper
./k8s-sec-to-eso-es -h

export ESO_CLUSTER_SECRET_STORE_NAME=onepassword

# dry run
./k8s-sec-to-eso-es --dry-run DIR

# run
./k8s-sec-to-eso-es DIR

# exclude files or directories (repeatable)
# glob on the path relative to DIR: * and ? within one segment, ** across segments
# a pattern without "/" also matches the base name anywhere
./k8s-sec-to-eso-es --exclude '**/official-repos.yaml' --exclude ci/argo-workflows DIR

# store output
## results only
./k8s-sec-to-eso-es DIR > k8s-sec-to-eso-es_results.txt
## complete
./k8s-sec-to-eso-es DIR > k8s-sec-to-eso-es_results.txt 2>&1
```

## test

```shell
go test ./...
```

`kustomize` in PATH enables the build check, in the script and in the tests.
