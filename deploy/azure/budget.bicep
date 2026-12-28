// Email warnings for this resource group. Separate from main.bicep on purpose: Microsoft lists
// Azure for Students under offers Cost Management does not support, so this may be refused there.
// A budget only warns. It never stops or deletes anything.
targetScope = 'resourceGroup'

param contactEmail string

@description('Monthly amount in the billing currency of the subscription.')
param amount int = 5

@description('First day of the current month. Leave the default.')
param startDate string = utcNow('yyyy-MM-01')

resource budget 'Microsoft.Consumption/budgets@2023-11-01' = {
  name: 'gk-monthly'
  properties: {
    category: 'Cost'
    amount: amount
    timeGrain: 'Monthly'
    timePeriod: { startDate: startDate }
    notifications: {
      half: { enabled: true, operator: 'GreaterThan', threshold: 50, contactEmails: [ contactEmail ] }
      most: { enabled: true, operator: 'GreaterThan', threshold: 80, contactEmails: [ contactEmail ] }
      forecast: { enabled: true, operator: 'GreaterThan', threshold: 100, thresholdType: 'Forecasted', contactEmails: [ contactEmail ] }
    }
  }
}
