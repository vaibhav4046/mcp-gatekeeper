#!/usr/bin/env bash
# Run once in Azure Cloud Shell. Lets ONE GitHub environment of ONE repository update the app,
# with a short-lived token and no stored password.
# Azure checks the environment name, NOT the branch. Until you limit the environment to main in
# GitHub (the commands this script prints), a workflow on any branch can use it.
set -euo pipefail
LOCATION=${LOCATION:?set LOCATION to the region you deployed to}
APP_GROUP=${APP_GROUP:-rg-gatekeeper}
ID_GROUP=${ID_GROUP:-rg-gatekeeper-id}
# GitHub puts the numeric owner and repository ids in the subject for repositories created after
# 15 July 2026. For your own fork: gh api repos/OWNER/REPO --jq '.owner.id, .id'
REPO=${REPO:-vaibhav4046/mcp-gatekeeper}
SUBJECT=${SUBJECT:-repo:vaibhav4046@115102797/mcp-gatekeeper@1467115826:environment:azure}

# The identity lives in its own group, so its rights on the app group cannot be used to edit it.
az group create --name "$ID_GROUP" --location "$LOCATION" --output none
az identity create --resource-group "$ID_GROUP" --name gk-deploy --output none
az identity federated-credential create --resource-group "$ID_GROUP" --identity-name gk-deploy --name github \
  --issuer https://token.actions.githubusercontent.com --subject "$SUBJECT" \
  --audiences api://AzureADTokenExchange --output none
az role assignment create --assignee-object-id "$(az identity show -g "$ID_GROUP" -n gk-deploy --query principalId -o tsv)" \
  --assignee-principal-type ServicePrincipal --role Contributor \
  --scope "$(az group show -n "$APP_GROUP" --query id -o tsv)" --output none

echo "FIRST limit the GitHub environment to main. Run these two commands where 'gh' is signed in as a repository admin:"
echo "  gh api -X PUT repos/$REPO/environments/azure -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'"
echo "  gh api -X POST repos/$REPO/environments/azure/deployment-branch-policies -f name=main -f type=branch"
echo "Then add these as VARIABLES (they are ids, not secrets) on the GitHub environment named 'azure':"
echo "  AZURE_CLIENT_ID=$(az identity show -g "$ID_GROUP" -n gk-deploy --query clientId -o tsv)"
echo "  AZURE_TENANT_ID=$(az account show --query tenantId -o tsv)"
echo "  AZURE_SUBSCRIPTION_ID=$(az account show --query id -o tsv)"
