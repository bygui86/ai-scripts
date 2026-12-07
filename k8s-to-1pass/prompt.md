# 

## v1 (hand written)

in folder k8s-sec-to-1pass-it we developed a script to migrate K8s Secrets to 1Password items
in folder k8s-sec-to-eso-es we developed a script to convert K8s Secrets to ESO ExternalSecrets
in folder k8s-sec-del we developed a script to delete K8s Secrets

analyse those scripts and merge them in a new one in folder k8s-to-1pass, written in golang
as before keep in consideration both K8s Secrets "kind: Secret" and Kustomize "secretGenerator" in kustomization.yaml
as before skip completely files with neither a Secret nor a secretGenerator (e.g. Secret for ServiceAccount "type: kubernetes.io/service-account-token")
follow categorisation used in k8s-sec-to-1pass-it

steps:
1. migrate K8s Secrets to 1Password items
2. convert K8s Secrets to ESO ExternalSecrets
3. delete K8s Secrets

features:
- "dry run" like in all previous scripts
- "debug" like in k8s-sec-to-1pass-it
- "import ssh key" like in k8s-sec-to-1pass-it
- "exclude" like in k8s-sec-to-eso-es
- "only first", new feature to perform all actions but only on the first k8s secret found
- log to stderr, final results table and totals to stdout

## v2 (shaped by "brain-dump" mod)

THE JOB
I want a new script written in Go, in folder k8s-to-1pass. It merges three scripts we built before. I want you to analyse them first, then combine them.

The three existing scripts:
- Folder k8s-sec-to-1pass-it: migrates K8s Secrets to 1Password items.
- Folder k8s-sec-to-eso-es: converts K8s Secrets to ESO ExternalSecrets.
- Folder k8s-sec-del: deletes K8s Secrets.

The new script runs these steps in order:
1. Migrate K8s Secrets to 1Password items.
2. Convert K8s Secrets to ESO ExternalSecrets.
3. Delete K8s Secrets.

Features:
- "dry run", like in all previous scripts.
- "debug", like in k8s-sec-to-1pass-it.
- "import ssh key", like in k8s-sec-to-1pass-it.
- "exclude", like in k8s-sec-to-eso-es.
- "only first", a new feature. It performs all actions, but only on the first K8s Secret found.
- Log to stderr. Print the final results table and totals to stdout.

THE WHY
unknown, ask me

THE GUARDRAILS
- Write it in Go (golang), in folder k8s-to-1pass.
- As before, handle both K8s Secrets ("kind: Secret") and Kustomize "secretGenerator" in kustomization.yaml.
- As before, skip completely any file with neither a Secret nor a secretGenerator. Example: a Secret for a ServiceAccount with "type: kubernetes.io/service-account-token".
- Follow the categorisation used in k8s-sec-to-1pass-it.
- Keep the behaviour of the previous scripts for dry run, debug, import ssh key and exclude.
- Logs go to stderr only. The results table and totals go to stdout only.

DONE MEANS
- The Go script exists in folder k8s-to-1pass and runs the three steps in order.
- Both Secrets and secretGenerator are handled, and files with neither are skipped.
- The categorisation matches k8s-sec-to-1pass-it.
- Dry run, debug, import ssh key, exclude and only first all work.
- Logs go to stderr, and the final results table and totals go to stdout.
- Other checks: unknown, ask me
