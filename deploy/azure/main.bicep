// mcp-gatekeeper on Azure: Container Apps, PostgreSQL Flexible Server, Key Vault, Azure Monitor.
// Deploy twice: first with deployApp=false (database, vault, logs), then create the database
// role with bootstrap.sql, then with deployApp=true. See README.md in this folder.
targetScope = 'resourceGroup'

param location string = resourceGroup().location

@description('Region of the database. Some subscriptions cannot create PostgreSQL B1MS in the app region.')
param dbLocation string = location

@description('Database server name, when Azure still holds the default name from a failed create.')
param dbServerName string = ''

@description('false on the first pass: the app cannot start until bootstrap.sql has created its role.')
param deployApp bool = false

@description('A public image, for example ghcr.io/<owner>/mcp-gatekeeper:<commit sha>. Needed when deployApp is true.')
param image string = ''

@secure()
@minLength(16)
param pgAdminPassword string

@secure()
@minLength(16)
param appDbPassword string

@secure()
@minLength(32)
param authToken string

@description('Optional CIDR list, for example ["203.0.113.7/32"]. Empty means any address may try; the token is still required.')
param allowedIps array = []

var suffix = uniqueString(resourceGroup().id)
var secretsUserRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'gk-logs-${suffix}'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    // hard ceiling of about 4.5 GB a month, under the 5 GB that is free
    workspaceCapping: { dailyQuotaGb: json('0.15') }
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'gk-insights-${suffix}'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logs.id
  }
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'gk-app-identity'
  location: location
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'gk-${suffix}'
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    softDeleteRetentionInDays: 7
  }
}

resource database 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: empty(dbServerName) ? 'gk-pg-${suffix}' : dbServerName
  location: dbLocation
  // B1MS with 32 GB is the size the free offer covers. Anything bigger is billed.
  sku: { name: 'Standard_B1ms', tier: 'Burstable' }
  properties: {
    version: '16'
    administratorLogin: 'gkadmin'
    administratorLoginPassword: pgAdminPassword
    storage: { storageSizeGB: 32, autoGrow: 'Disabled' }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    highAvailability: { mode: 'Disabled' }
    network: { publicNetworkAccess: 'Enabled' }
  }

  resource gatekeeperDb 'databases' = {
    name: 'gatekeeper'
  }

  // 0.0.0.0 is Azure's rule for "services inside Azure". It is wider than this app alone: the
  // protection is verified TLS, a random password and a role that can only edit two tables.
  resource azureServices 'firewallRules' = {
    name: 'allow-azure-services'
    dependsOn: [ gatekeeperDb ] // one change to the server at a time
    properties: { startIpAddress: '0.0.0.0', endIpAddress: '0.0.0.0' }
  }
}

resource databaseUrlSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'database-url'
  properties: {
    value: 'postgresql://gatekeeper_app:${uriComponent(appDbPassword)}@${database.properties.fullyQualifiedDomainName}:5432/gatekeeper?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt'
  }
}

resource authTokenSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'auth-token'
  properties: { value: authToken }
}

// The app may read these two secrets and nothing else in the vault.
resource readDatabaseUrl 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: databaseUrlSecret
  name: guid(databaseUrlSecret.id, identity.id)
  properties: {
    roleDefinitionId: secretsUserRole
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource readAuthToken 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: authTokenSecret
  name: guid(authTokenSecret.id, identity.id)
  properties: {
    roleDefinitionId: secretsUserRole
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource environment 'Microsoft.App/managedEnvironments@2026-03-02-preview' = if (deployApp) {
  name: 'gk-env'
  location: location
  properties: {
    // some subscriptions otherwise get an "express" environment, which refuses the Application Insights setting
    environmentMode: 'WorkloadProfiles'
    workloadProfiles: [ { name: 'Consumption', workloadProfileType: 'Consumption' } ]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
    // Traces go to Application Insights. It accepts no OpenTelemetry metrics, so the app sends none.
    appInsightsConfiguration: { connectionString: insights.properties.ConnectionString }
    openTelemetryConfiguration: {
      tracesConfiguration: { destinations: [ 'appInsights' ] }
    }
  }
}

resource app 'Microsoft.App/containerApps@2024-03-01' = if (deployApp) {
  name: 'gk-app'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  properties: {
    managedEnvironmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        transport: 'http'
        allowInsecure: false // TLS ends here; plain HTTP is redirected
        ipSecurityRestrictions: [for (cidr, i) in allowedIps: {
          name: 'allow-${i}'
          action: 'Allow'
          ipAddressRange: cidr
        }]
      }
      secrets: [
        { name: 'database-url', keyVaultUrl: databaseUrlSecret.properties.secretUri, identity: identity.id }
        { name: 'auth-token', keyVaultUrl: authTokenSecret.properties.secretUri, identity: identity.id }
      ]
    }
    template: {
      containers: [
        {
          name: 'gatekeeper'
          image: image
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: [
            { name: 'DATABASE_URL', secretRef: 'database-url' }
            { name: 'GATEKEEPER_AUTH_TOKEN', secretRef: 'auth-token' }
            { name: 'GATEKEEPER_REQUIRE_DB_TLS', value: '1' }
            // B1MS allows about 50 connections in total
            { name: 'GATEKEEPER_POOL_MAX', value: '10' }
            { name: 'GATEKEEPER_LOG_FORMAT', value: 'json' }
            // the container's disk is thrown away, so trace lines also go to Log Analytics
            { name: 'GATEKEEPER_AUDIT_LOG', value: '1' }
            { name: 'OTEL_METRICS_EXPORTER', value: 'none' }
          ]
          probes: [
            { type: 'Startup', httpGet: { path: '/healthz', port: 8000 }, periodSeconds: 3, failureThreshold: 30 }
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8000 }, periodSeconds: 30 }
            { type: 'Readiness', httpGet: { path: '/readyz', port: 8000 }, periodSeconds: 15, timeoutSeconds: 5 }
          ]
        }
      ]
      // Sessions are transactions held in memory, so never more than one copy. Zero when idle.
      scale: { minReplicas: 0, maxReplicas: 1 }
    }
  }
  dependsOn: [ readDatabaseUrl, readAuthToken ]
}

output databaseHost string = database.properties.fullyQualifiedDomainName
output keyVaultName string = vault.name
output appName string = deployApp ? app.name : ''
output url string = deployApp ? 'https://${app!.properties.configuration.ingress.fqdn}' : ''
