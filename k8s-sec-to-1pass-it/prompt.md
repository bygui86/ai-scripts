# Move Secrets to 1Password

## v1 (hand written)

I need to store all K8s Secret (kind: Secret) into 1Password (1Pass)
secrets are in yaml files
a yaml file can contain multiple secrets
1 secret -> 1 1Pass item
include kustomize secretGenerator, both envs and referenced files
secrets belong to different environments, so we use multiple 1Pass vaults
a secret belongs only to 1 environment at a time
to distinguish in which vault to create the 1Pass item, use kustomize overlays (overlays/<ENV>)
if it's not clear to which environment a secret belongs, skip and flag it
1Pass item type depends on the secret type (opaque, tls cert, file); for example if the secret contains a file create a 1Pass note, if the secret contains a certificate create a 1Pass certificate, if the secret contains an ssh key create a 1Pass ssh key, and so on
1Pass item name = secret "metadata.name" or secretGenerator "file name"
1Pass item fields = secret "data" or "stringData" fields

environments: test, prod

I want a shell script using 1Pass CLI to create items
1Pass account must be provided via OP_ACCOUNT env var
1Pass vaults must be provided via OP_VAULT_<ENV> env vars
take into account I run the script on my machine, which is already logged in 1Pass with my account and has permissions to write into listed vaults

## v2 (shaped by "brain-dump" mod)

THE JOB
I want a shell script that uses the 1Password (1Pass) CLI to store all Kubernetes Secrets (kind: Secret) as 1Pass items.
- The secrets are in yaml files. One yaml file can contain multiple secrets.
- One secret becomes one 1Pass item.
- Include kustomize secretGenerator entries, both envs and referenced files.
- The script scans the directory I give as a parameter and the whole tree within it.

THE WHY
- I want all my K8s secrets stored in 1Pass.
- Secrets belong to different environments (test, prod), so I use multiple 1Pass vaults.
- I run the script on my own machine. It is already logged in to 1Pass with my account and has permission to write into the listed vaults.

THE GUARDRAILS
- A secret belongs to only 1 environment at a time.
- To pick the vault for an item, use the kustomize overlays (overlays/<ENV>).
- Environments: test, prod.
- If it is not clear which environment a secret belongs to, skip it and flag it.
- Provide the 1Pass account through the OP_ACCOUNT env var.
- Provide the vaults through OP_VAULT_<ENV> env vars.
- 1Pass item type depends on the secret type (opaque, tls cert, file). Examples:
  - secret contains a file: create a 1Pass note.
  - secret contains a certificate: create a 1Pass certificate.
  - secret contains an ssh key: create a 1Pass ssh key.
  - and so on for other types.
- Item name is the secret "metadata.name". For a secretGenerator entry, use the generator entry name, including entries that have both envs and files.
- Item fields are the secret "data" or "stringData" fields.
- If an item with the same name already exists in the vault, create a duplicate with "-DUPLICATE" as suffix.

DONE MEANS
- unknown: ask me

## additional

* clarify "if anything failed" in the above statement "It ends with a summary table and exits 1 if anything failed."
* I installed shellcheck meanwhile
* move the fake op from "/tmp/opstub/op" to "secrets-to-1pass/op-stub/op"
* remember to decode (base64) secret "data" before creating 1Pass item
