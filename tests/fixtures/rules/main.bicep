param location string = resourceGroup().location

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: 'kv-shop'
}

resource signingKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'signing'
  properties: {
    kty: 'RSA'
    keySize: 2048
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'stshop'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    minimumTlsVersion: 'TLS1_0'
  }
}

resource site 'Microsoft.Web/sites@2023-12-01' = {
  name: 'web-shop'
  location: location
  properties: {
    siteConfig: {
      minTlsVersion: '1.1'
    }
  }
}

resource appgw 'Microsoft.Network/applicationGateways@2024-05-01' = {
  name: 'agw-shop'
  location: location
  properties: {
    sslPolicy: {
      policyType: 'Predefined'
      policyName: 'AppGwSslPolicy20170401'
    }
  }
}
