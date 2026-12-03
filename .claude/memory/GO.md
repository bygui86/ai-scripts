# Go

- 2026-12-02: gopkg.in/yaml.v3 emits a HeadComment on the first key of a sequence item as `- # comment`. Put it on the item mapping node instead to get the comment above `- key:`. Seen in k8s-sec-to-eso-es.
- 2026-12-02: k8s-sec-to-eso-es is Go, not bash+yq like its siblings. Reason: per-key comment moves and in-place kustomization.yaml edits. Tests run e2e on testdata/repo copied to a temp dir.
