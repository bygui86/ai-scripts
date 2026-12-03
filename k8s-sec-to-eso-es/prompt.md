Convert every K8s Secret in this repo into an External Secrets Operator ExternalSecret.

Reference:
- API: https://external-secrets.io/latest/api/externalsecret/ (apiVersion external-secrets.io/v1)
- Example to review first: <path/to/secret.yaml> and <path/to/externalsecret.yaml>

Before starting:
- Find all Secret manifests: grep -rlE '^kind:\s*Secret\s*$' --include='*.yaml' --include='*.yml' .
- Find all Kustomize secretGenerator entries in kustomization.yaml files.
- Show me all Secrets found as a table: Secret name | source (manifest or secretGenerator) | relative path. Wait for my confirmation before converting.
- If any file is unreadable or unwritable due to permissions, stop and tell me. Do not work around it.
- Ask me a few questions if anything is unclear. Ask in one batch.

Mapping rules:
- metadata.name = Secret metadata.name
- No metadata.namespace (Kustomize manages it)
- spec.refreshInterval = 12h
- spec.secretStoreRef.kind = ClusterSecretStore
- spec.secretStoreRef.name = <ESO_CLUSTER_SECRET_STORE_NAME> (env var)
- spec.target.name = Secret metadata.name
- spec.target.creationPolicy = Orphan
- spec.target.template.type = Secret type; omit if type is Opaque or missing
- Secret metadata.labels and metadata.annotations go to spec.target.template.metadata; omit template.metadata if both are empty
- One spec.data entry per key in Secret data or stringData:
  - secretKey = the Secret key
  - remoteRef.key = "<Secret metadata.name>/<Secret key>" (1Password item/field)
  - no remoteRef.property
- Keep comments attached to individual keys or labels. Drop file header comments.

secretGenerator entries:
- Secret name = generator "name"; type = generator "type"
- Labels/annotations = generator "options" plus generatorOptions in the same kustomization.yaml
- Keys: "literals" key=value -> key; "files" key=path -> key, plain path -> file basename; "envs" -> every key in the env file
- Output file: <generator-name>-externalsecret.yaml in the kustomization.yaml directory
- Add it to resources and comment out the whole generator entry
- Without disableNameSuffixHash, Kustomize appended a hash to the name and rewrote references. The ExternalSecret name has no hash. List every resource that references the Secret.

Files:
- Secret file named secret.yaml -> externalsecret.yaml in the same directory
- Secret file with another name -> <name>-externalsecret.yaml (e.g. argocd-secret.yaml -> argocd-secret-externalsecret.yaml)
- Multi-document Secret files -> one ExternalSecret file, documents separated by ---
- Files mixing Secrets with other kinds: convert only the Secrets, ask me how to split the file
- Keep the original Secret files.

kustomization.yaml in the same directory:
- Add the ExternalSecret file to resources where the Secret file was
- Comment out the Secret file right below it
- If the Secret entry was already commented out, add the ExternalSecret entry commented out too
- Keep inline comments such as "# custom"
- Secret not referenced by any kustomization.yaml: report it, do not add anything

Check and report:
- Labels added via Kustomize "labels:" or "commonLabels"/"commonAnnotations" land on the ExternalSecret, not the generated Secret, once template.metadata is set. Flag any functional ones, e.g. argocd.argoproj.io/secret-type. Do not fix unless I say so.
- Secrets using base64 "data": remind me that 1Password must hold the raw values.
- Same Secret name in multiple places: list them, since they share one 1Password item.
- Run "kustomize build" on every changed directory and its parents. Report ExternalSecret and Secret counts.
- Finish with a table of all ExternalSecrets: name | relative path.

Do not commit.