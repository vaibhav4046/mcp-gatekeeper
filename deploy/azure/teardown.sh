#!/usr/bin/env bash
# Delete everything this folder created, including the database and its data.
set -euo pipefail
APP_GROUP=${APP_GROUP:-rg-gatekeeper}
ID_GROUP=${ID_GROUP:-rg-gatekeeper-id}

echo "This permanently deletes the resource groups '$APP_GROUP' and '$ID_GROUP' with everything in them."
read -r -p "Type the word delete to continue: " answer
[ "$answer" = delete ] || { echo "nothing deleted"; exit 1; }

vaults=$(az keyvault list --resource-group "$APP_GROUP" --query "[].name" -o tsv 2>/dev/null || true)
for group in "$APP_GROUP" "$ID_GROUP"; do
  if [ "$(az group exists --name "$group")" = true ]; then
    az group delete --name "$group" --yes
  fi
done
for vault in $vaults; do # a deleted vault lingers for 7 days and keeps its name unless purged
  az keyvault purge --name "$vault"
done
echo "done"
