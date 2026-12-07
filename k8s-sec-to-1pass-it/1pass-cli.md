# 1Password CLI

## commands

```shell
# set op account
export OP_ACCOUNT=#account_id

# set vault
export VAULT=#vault_name # (e.g. gke-test-plt)

# list items
op item list --vault ${VAULT}

# get item
export ITEM_NAME=#... # (e.g. provider-certificate)
op item get ${ITEM_NAME} --vault ${VAULT}

# get item in JSON
export ITEM_NAME=#... # (e.g. provider-certificate)
op item get ${ITEM_NAME} --vault ${VAULT} --format json

# get single field
export ITEM_NAME=#... # (e.g. ui-login)
export FIELD_NAME=#... # (e.g. username)
op item get ${ITEM_NAME} --vault ${VAULT} --fields label=${FIELD_NAME}
```
