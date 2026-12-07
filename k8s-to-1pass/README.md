# Replace K8s Secrets with 1Password items via ESO ExternalSecrets

## description

Merges three scripts into one Go program and runs their steps in order:

1. migrate K8s Secrets to 1Password items (was `k8s-sec-to-1pass-it`)
2. convert K8s Secrets to ESO ExternalSecrets (was `k8s-sec-to-eso-es`)
3. delete K8s Secrets (was `k8s-sec-del`)

Sources: `kind: Secret` documents (multi-document files) and Kustomize `secretGenerator` entries (literals, files, envs, env).
Files with neither are skipped completely, e.g. a `kubernetes.io/service-account-token` Secret.

Per Secret gate: step 2 and 3 run only when the 1Password item is `CREATED` or `EXISTS` (`PLANNED` in a dry run).
Any other Secret is kept untouched and reported with its reason.
A Secret is never deleted without an ExternalSecret that was written in the same run.

### naming

- 1Password item title: `<namespace>_<secret name>`
- namespace: `metadata.namespace`, else `namespace:` of the `kustomization.yaml` in the Secret's directory or above, else of the only `kustomization.yaml` listing it. None found, or several: the title starts with `base` (`base_<name>`) and the ExternalSecret gets no namespace.
- Secure Note Secret with several files: one item per file, `<namespace>_<name>-<key>`, plus `<namespace>_<name>` for the other keys.
- ExternalSecret `remoteRef.key`: `<item title>/<field label>`. Labels: `username`, `password`, `credential`, `notesPlain`, `private key`, else the Secret key. Document files use the file name.
- Several Secrets with the same title in one vault: the title uses the name Kustomize builds, with `namePrefix` of the kustomizations above the Secret, else their `nameSuffix` (`<namespace>_<prefix><name>`). The ExternalSecret keeps the original name and has no `spec.target.name`, so the created Secret follows the ExternalSecret name that Kustomize renames. Without either, the title stays.
- Same title, same values in two places: one shared item. Same title, different values: `CONFLICT`, the second is kept.
- Item already in the vault: `EXISTS`, values are not compared.

Categories are the ones of `k8s-sec-to-1pass-it` (DOCUMENT, SSH_KEY, SECURE_NOTE, LOGIN, API_CREDENTIAL, PASSWORD).

### vault and ClusterSecretStore per environment

Each Secret gets a 1Password vault and an ESO ClusterSecretStore, so the ExternalSecret reads the vault its item went to.

| Setting                        | Variable                                 |
|:-------------------------------|:-----------------------------------------|
| one vault for everything       | `OP_VAULT_SINGLE`                        |
| vault per env                  | `OP_VAULT_MULTI_<ENV>`                   |
| vault outside `overlays/<env>` | `OP_VAULT_MULTI_DEFAULT`                 |
| one store for everything       | `ESO_CLUSTER_SECRET_STORE_SINGLE`        |
| store per env                  | `ESO_CLUSTER_SECRET_STORE_MULTI_<ENV>`   |
| store outside `overlays/<env>` | `ESO_CLUSTER_SECRET_STORE_MULTI_DEFAULT` |

- `*_SINGLE` set: used for every Secret, `overlays/<env>` and the `MULTI` variables are ignored.
- Otherwise the first `overlays/<env>` in the Secret's path, relative to DIR, picks the variable. The env is upper case, other characters become `_`: `prod` gives `OP_VAULT_MULTI_PROD`, `gke-test` gives `OP_VAULT_MULTI_GKE_TEST`. For a generator the path is the one of its `kustomization.yaml`.
- No `overlays/<env>` in the path: the `DEFAULT` variable. An env folder named `default` shares it.
- Variable not set: `NO_VAULT` or `NO_STORE`. Nothing is done for that Secret, not even the 1Password item, and its files stay.
- Startup needs `OP_VAULT_SINGLE` or at least one `OP_VAULT_MULTI_<ENV>`, and the same for the store.
- Titles are checked per vault, so the same `<namespace>_<name>` in two vaults is two items, not a conflict.

### step 2 and 3 details

- ExternalSecret files: `secret.yaml` becomes `externalsecret.yaml`, `x.yaml` becomes `x-externalsecret.yaml`, a generator `NAME` becomes `NAME-externalsecret.yaml`. Existing files are never overwritten.
- Step 2 edits `kustomization.yaml` like `k8s-sec-to-eso-es`. Step 3 then removes the Secret documents, the commented-out entries, the generator and its referenced files.
- A file still listed by a kustomization (for example an excluded one) is kept: `KEPT`.
- A file holding other kinds is rewritten without the Secret documents, never deleted.
- A file holding other kinds also gets its ExternalSecret file added to `resources` of the kustomization that lists it, so the ExternalSecret is deployed.
- A file listed as a patch (`patches`, `patchesStrategicMerge`, `patchesJson6902`) is not a full Secret: status `PATCH`, nothing is done for it.
- A file referenced by a generator that is not removed is kept.

### logs and output

- stderr: logs, per-step progress, notes, `--debug` output.
- stdout: results table (one row per Secret), totals and reconciliation line only.
- exit code 1 if an item failed.

## statuses

The results table has one status per step. Anything other than a fine status leaves the Secret and its files untouched.

### 1Password column (step 1)

| Status            | Meaning                                                                                                | What to do                                                                                    |
|:------------------|:-------------------------------------------------------------------------------------------------------|:----------------------------------------------------------------------------------------------|
| `CREATED`         | Item created and verified.                                                                             | Nothing.                                                                                      |
| `EXISTS`          | An item with that title is already in the vault. Values are not compared.                              | Check it is the right item.                                                                   |
| `PLANNED`         | Dry run: the item would be created.                                                                    | Nothing.                                                                                      |
| `FAILED`          | `op` failed, the item is missing or incomplete, or `ssh-keygen` could not read a key.                  | Rerun with `--debug`. Check the vault for a partial item.                                     |
| `IMPORT_MANUALLY` | SSH key and `--import-ssh-key` not set. The op CLI cannot import SSH keys.                             | Import it in the desktop app, or rerun with `--import-ssh-key`.                               |
| `CONFLICT`        | Same title in the same vault as an earlier Secret, with different values. The first one owns the item. | Fix the naming (a `namePrefix` or `nameSuffix` resolves it) or handle it by hand.             |
| `BINARY`          | The Secret has non-text keys.                                                                          | Handle it by hand.                                                                            |
| `EMPTY`           | The Secret has no data.                                                                                | Nothing to migrate.                                                                           |
| `NO_VAULT`        | No vault variable for this Secret.                                                                     | Set `OP_VAULT_SINGLE` or `OP_VAULT_MULTI_<ENV>` / `_DEFAULT`.                                 |
| `NO_STORE`        | No store variable for this Secret.                                                                     | Set `ESO_CLUSTER_SECRET_STORE_SINGLE` or `ESO_CLUSTER_SECRET_STORE_MULTI_<ENV>` / `_DEFAULT`. |
| `NO_NAME`         | No `metadata.name`.                                                                                    | Fix the manifest.                                                                             |
| `MISSING_FILE`    | A secretGenerator references a file that does not exist.                                               | Fix the kustomization.                                                                        |
| `PARSE_ERROR`     | The file looks like a Secret but is not valid YAML.                                                    | Fix the file.                                                                                 |
| `PATCH`           | The file is listed as a patch by a kustomization. It is not a full Secret.                             | Nothing.                                                                                      |

Only `CREATED`, `EXISTS` and `PLANNED` go on to step 2 and 3.

### ExternalSecret column (step 2)

| Status    | Meaning                                                                              |
|:----------|:-------------------------------------------------------------------------------------|
| `WRITTEN` | ExternalSecret file written.                                                         |
| `PLANNED` | Dry run: it would be written.                                                        |
| `SKIPPED` | The target file exists, or another source produces the same file. Never overwritten. |
| `-`       | Not eligible, because step 1 did not end in `CREATED`, `EXISTS` or `PLANNED`.        |

### Delete column (step 3)

| Status    | Meaning                                                                                                                |
|:----------|:-----------------------------------------------------------------------------------------------------------------------|
| `DELETED` | Secret removed from its file, or the file or generator removed.                                                        |
| `PLANNED` | Dry run: it would be removed.                                                                                          |
| `KEPT`    | A kustomization still lists the file, or the generator block could not be found or commented out. The note says which. |
| `-`       | No ExternalSecret was written.                                                                                         |

### kustomize build line

`ok` or `FAILED` per changed directory, only on a real run and only if `kustomize` is in PATH.

## build

```shell
go build -o k8s-to-1pass .
```

## test

```shell
go vet

go test ./...
```

## commands

```shell
# helper
./k8s-to-1pass -h

export OP_ACCOUNT=#account_id

# one vault and one store for everything
export OP_VAULT_SINGLE=#vault_name
export ESO_CLUSTER_SECRET_STORE_SINGLE=onepassword

# or one per overlays/<env>, DEFAULT for Secrets outside overlays
# export OP_VAULT_MULTI_PROD=#vault_name OP_VAULT_MULTI_TEST=#vault_name OP_VAULT_MULTI_DEFAULT=#vault_name
# export ESO_CLUSTER_SECRET_STORE_MULTI_PROD=#store ESO_CLUSTER_SECRET_STORE_MULTI_TEST=#store ESO_CLUSTER_SECRET_STORE_MULTI_DEFAULT=#store

# dry run
./k8s-to-1pass --dry-run DIR

# run
./k8s-to-1pass DIR

# run only on the 1st Secret found
./k8s-to-1pass --only-first DIR

# import ssh keys (op CLI cannot, so a concealed field plus ssh-keygen values)
./k8s-to-1pass --import-ssh-key DIR

# debug: every op call, redacted input, op stderr
./k8s-to-1pass --debug DIR

# exclude files or directories (repeatable)
# glob on the path relative to DIR: * and ? within one segment, ** across segments
# a pattern without "/" also matches the base name anywhere
./k8s-to-1pass --exclude '**/official-repos.yaml' --exclude ci/argo-workflows DIR

# store output
## results only
./k8s-to-1pass DIR > k8s-to-1pass_results.txt
## complete
./k8s-to-1pass --debug DIR > k8s-to-1pass_complete.txt 2>&1
```

Tests run end to end on temp copies of `testdata/` (the test data of the two older scripts) and of inline trees.
They use the fake `op` in `op-stub/op` (needs `bash` and `jq`), never 1Password.
`ssh-keygen` and `kustomize` in PATH enable the SSH import test and the build check.

## output

```text
Results
SECRET      SOURCE       ITEM        CATEGORY  1PASSWORD  EXTERNALSECRET  DELETE   NOTE
ns1/creds   secret.yaml  ns1_creds   LOGIN     CREATED    WRITTEN         DELETED  externalsecret.yaml; ...

Totals: secrets=1
  1Password:      CREATED=1
  ExternalSecret: WRITTEN=1
  Delete:         DELETED=1
Reconciliation: secrets=1 stored=1 (items=1) externalsecrets=1 deleted=1 not-stored=0
kustomize build: ok=1 failed=0
```

## not verified

- Never run against a real 1Password vault. Only the stub `op` is tested.
- ESO key syntax `<item>/<field>` follows the ESO 1Password SDK provider docs. Document file references (`<item>/<file name>`) follow the 1Password secret reference syntax and are not checked against a live ESO.
