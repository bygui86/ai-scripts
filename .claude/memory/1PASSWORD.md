# 1Password CLI (op 2.42)

- 2026-12-01: `op item edit` treats ANY piped stdin as a JSON template.
  An inherited loop pipe gives "invalid JSON provided". Give every op call
  explicit stdin: a JSON pipe or `</dev/null`.
- 2026-12-01: Editing a DOCUMENT item from JSON (stdin or --template) exits 0
  but keeps no new fields and drops attachments. Use assignment statements
  instead: `label[password]=v`, `label[text]=v`, `key[file]=path`.
  Escape `.` `=` `\` in labels. Verified on real vault.
- 2026-12-01: `op item edit --format json` returns the saved item. Check it:
  op can exit 0 without keeping a field.
- 2026-12-01: CLI cannot import existing SSH keys (docs: desktop app only).
  An SSHKEY field with an imported key is stored as plain text, with no
  fingerprint or key type. secrets-to-1pass.sh skips them by default.
- 2026-12-01: `[file]=path` attachment name = the field label, not the basename.
- Templates: `op item template get "<Category>"` needs no vault; field ids:
  LOGIN username/password, API_CREDENTIAL credential, PASSWORD password,
  SECURE_NOTE notesPlain, SSH_KEY private_key (SSHKEY).
- 2026-12-03: secrets-to-1pass is_privkey regex `-----BEGIN [A-Z ]*PRIVATE KEY` also matches PGP blocks and JSON service-account keys. Suspected cause of GPG, rclone-gdrive and op-scim items landing in IMPORT_MANUALLY (SSH_KEY). Fixed 2026-12-04: anchored regex, PGP -> DOCUMENT, JSON -> SECURE_NOTE. Not yet verified on the real repos.
- 2026-12-04: anonymise-secrets MATCH compared literals to the string "*=xxx", so literal generators were rewritten on every run. Now tests the "=xxx" suffix. Output has `file <- secret:/generator:` provenance and a `reconcile:` line.
- 2026-12-03: anonymise-secrets counts files, secrets-to-1pass counts items (1 file -> N secrets; kustomization -> referenced files). Totals never match by design. Reconcile via source files: plt-gitops 89 vs 85 (+4 extra referenced files), cicd 14 vs 14.
- 2026-12-07: k8s-to-1pass gates ES and delete per Secret on item status CREATED/EXISTS. Same title with different values across paths is CONFLICT (namespace_name can clash across overlays). Not yet run on a real vault.
- 2026-12-07: k8s-to-1pass env vars: OP_VAULT_SINGLE | OP_VAULT_MULTI_<ENV>|DEFAULT and ESO_CLUSTER_SECRET_STORE_SINGLE | ..._MULTI_<ENV>|DEFAULT. Env = first overlays/<env> in the path relative to DIR. Missing var: NO_VAULT / NO_STORE, nothing done (also no item, so no orphan item without ES).
