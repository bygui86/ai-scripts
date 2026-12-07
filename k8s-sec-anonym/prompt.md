# Anonymise K8s Secrets in YAML files

## iteration 1

task description:
- write a script (shell or golang) to anonymise K8s Secret in yaml files
- anonymise means replacing real secret with a "xxx" string
- yaml files can be at any depth in a directory tree
- "example/input.yaml" is a regular K8s Secret, "example/output.yaml" is the anonymised output

before starting the task, if something is not clear make few questions

## iteration 2

anonymise secretGenerator literals is fine, but also external files pointed by "files:" (like "grafana.ini") must be anonymised
format of external files could be any: yaml, ini, toml, json, plain test, env
