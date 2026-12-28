# Running mcp-gatekeeper on Azure

**Status: not yet run on Azure.** Checked without a subscription: the Bicep files compile
(`bicep build` 0.50.24); every `az` command here parses in Azure CLI 2.94.1; the database script
passes the app's own safety check on a local copy of Azure's documented permission layout (CI
repeats this); and the container was tested locally.

```mermaid
flowchart LR
  agent[Agent] -- "HTTPS + bearer token" --> app[Container App<br/>0 to 1 replica]
  app -- "TLS, verify-full<br/>small role" --> pg[(PostgreSQL<br/>B1MS)]
  kv[Key Vault] -- "managed identity" --> app
  app -- "logs, traces" --> mon[Azure Monitor]
  gha[GitHub Actions] -- "OIDC, no password" --> app
```

## Expected cost

Prices are Microsoft's public list for UK South in US dollars, read on 28 December 2026.

| Part | Expected per month | If the free offers do not apply |
|---|---|---|
| Container Apps, 0.25 vCPU and 0.5 GiB, scale to zero | $0 (free for the first 180,000 vCPU-seconds, about 200 busy hours) | about $20 if something keeps it awake all month |
| PostgreSQL B1MS + 32 GB | $0 (750 hours and 32 GB free for 12 months on Azure for Students) | about $18 ($0.019 an hour + $0.133 a GB) |
| Key Vault | under $0.01 | under $0.01 |
| Log Analytics and Application Insights | $0 (capped at 0.15 GB a day) | $0 |
| Image storage (GitHub registry, public) | $0 | $0 |
| **Total** | **about $0** | **about $38 at the very worst** |

Free offers: [Azure for Students](https://azure.microsoft.com/en-gb/free/students),
[Container Apps billing](https://learn.microsoft.com/en-us/azure/container-apps/billing).

## Before you start

1. Merge the pull request, or the deploy workflow cannot be started (GitHub only offers manual
   workflows that exist on the default branch).
2. In GitHub: Actions, **deploy-azure**, Run workflow, leave "deploy" unticked. This pushes the image.
3. In GitHub: your profile, Packages, `mcp-gatekeeper`, Package settings, change visibility to
   **Public**. This cannot be undone.

## Azure Cloud Shell (Bash), one session

```bash
# Azure for Students limits which regions you may use. This prints yours.
az policy assignment list --query "[].parameters.listOfAllowedLocations.value" -o json
export LOCATION=uksouth        # change if uksouth is not in the list above

for p in Microsoft.App Microsoft.OperationalInsights Microsoft.Insights \
         Microsoft.DBforPostgreSQL Microsoft.KeyVault Microsoft.ManagedIdentity; do
  az provider register --namespace "$p" --wait
done

git clone https://github.com/vaibhav4046/mcp-gatekeeper && cd mcp-gatekeeper

# Made here, kept only in this shell and in Key Vault. Never commit them.
export PG_ADMIN_PASSWORD="Aa1-$(openssl rand -hex 24)"
export APP_DB_PASSWORD="$(openssl rand -hex 24)"
export AUTH_TOKEN="$(openssl rand -hex 32)"
secrets=(pgAdminPassword="$PG_ADMIN_PASSWORD" appDbPassword="$APP_DB_PASSWORD" authToken="$AUTH_TOKEN")

# Pass 1: database, vault, logs (about 10 minutes)
az group create --name rg-gatekeeper --location "$LOCATION"
az deployment group create -g rg-gatekeeper -n main -f deploy/azure/main.bicep -p "${secrets[@]}"

# The small database role and the demo tables
PGHOST_NAME=$(az deployment group show -g rg-gatekeeper -n main --query properties.outputs.databaseHost.value -o tsv)
PGPASSWORD="$PG_ADMIN_PASSWORD" psql "host=$PGHOST_NAME dbname=gatekeeper user=gkadmin sslmode=require" \
  -v app_password="$APP_DB_PASSWORD" -f deploy/azure/bootstrap.sql

# Pass 2: the app
az deployment group create -g rg-gatekeeper -n main -f deploy/azure/main.bicep -p "${secrets[@]}" \
  deployApp=true image="ghcr.io/vaibhav4046/mcp-gatekeeper:$(git rev-parse HEAD)"

# Proof: 401 for a stranger, "ready", and a real answer with the token
URL=$(az deployment group show -g rg-gatekeeper -n main --query properties.outputs.url.value -o tsv)
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$URL/mcp"
curl -s "$URL/readyz"; echo
curl -s "$URL/mcp" -H "Authorization: Bearer $AUTH_TOKEN" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'

# Budget email (Azure for Students may refuse it; that does not affect the rest)
az deployment group create -g rg-gatekeeper -f deploy/azure/budget.bicep -p contactEmail=YOU@example.com

# Let GitHub deploy without a password, then add the three printed variables in GitHub
LOCATION="$LOCATION" bash deploy/azure/github-oidc.sh
```

Two errors you might meet:

- `LocationIsOfferRestricted` in pass 1: your subscription cannot create PostgreSQL in that region.
  Run `az group delete --name rg-gatekeeper --yes`, set `LOCATION` to another allowed region and retry.
- `psql` times out: allow Cloud Shell's own address, then run `psql` again.

  ```bash
  MYIP=$(curl -s https://api.ipify.org)
  az postgres flexible-server firewall-rule create -g rg-gatekeeper --server-name "${PGHOST_NAME%%.*}" \
    --name cloudshell --start-ip-address "$MYIP" --end-ip-address "$MYIP"
  ```

If Cloud Shell times out and the three passwords are lost, make new ones and run both passes and
`bootstrap.sql` again.

The image tag must be the commit the workflow built. If `main` has moved since, check out that commit.

## Stop paying, or delete everything

```bash
az postgres flexible-server stop -g rg-gatekeeper -n "$(az postgres flexible-server list -g rg-gatekeeper --query '[0].name' -o tsv)"
bash deploy/azure/teardown.sh     # deletes it all, after you type "delete"
```

A stopped database starts again by itself after 7 days.

## Limits

- One replica. Sessions live in memory, so a restart or scale to zero ends them.
- One token stands for one agent. Run a second deployment for a second agent.
- No rate limit. Use `allowedIps` to allow only your own address:
  `-p allowedIps='["203.0.113.7/32"]'`.
- The database accepts connections from inside Azure (not only from this app). A private network
  would be tighter, but adds a load balancer and public IP charges.
- A very large `SELECT` is read into memory before it is cut to 200 rows.
- Trace lines sent to Log Analytics contain the SQL text, with secrets and emails redacted.
