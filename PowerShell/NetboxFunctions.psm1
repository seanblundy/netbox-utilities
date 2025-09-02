function Get-PlainToken {
    param([string]$Token,[securestring]$SecureToken)
    if ($Token) { return $Token }
    if ($SecureToken) { return (New-Object System.Net.NetworkCredential("", $SecureToken)).Password }
    if ($env:NETBOX_TOKEN) { return $env:NETBOX_TOKEN }
    throw "No API token provided. Pass -ApiToken <string> or set NETBOX_TOKEN env var."
}

function New-ApiUri {
    param([string]$NetBoxUrl,[string]$Path,[hashtable]$Query)
    $base = $NetBoxUrl.TrimEnd('/') + $Path
    if ($Query -and $Query.Count) {
        $qs = ($Query.GetEnumerator() | ForEach-Object { "{0}={1}" -f [uri]::EscapeDataString($_.Key), [uri]::EscapeDataString([string]$_.Value) }) -join '&'
        return $base + "?" + $qs
    }
    return $base
}

function Invoke-NetBoxApi {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        [Parameter(Mandatory)] [ValidateSet('GET','POST','PATCH','DELETE')] [string] $Method,
        [Parameter(Mandatory)] [string] $NetBoxUrl,
        [Parameter(Mandatory)] [string] $ApiToken,
        [Parameter(Mandatory)] [string] $Path,
        [hashtable] $Query,
        [object] $Body,
        [switch] $IgnoreCertErrors
    )
    # Handle TLS certificate ignoring based on PowerShell version
    if ($IgnoreCertErrors) {
        if ($PSVersionTable.PSVersion.Major -ge 6) { # PowerShell 6 and above (including 7)
            # For PowerShell 6/7+, use -SkipCertificateCheck parameter
            $SkipCertificateCheckParam = @{ SkipCertificateCheck = $true }
        } else { # PowerShell 5.1 and below
            # For PowerShell 5.1, use ServicePointManager
            try {
                add-type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(
        ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) { return true; }
}
"@
                [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
                [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
            } catch { Write-Warning "Failed to configure ServicePointManager for TLS certificate ignoring: $($_.Exception.Message)" }
        }
    }

    $uri = New-ApiUri -NetBoxUrl $NetBoxUrl -Path $Path -Query $Query
    $headers = @{ "Authorization" = "Token $ApiToken"; "Accept"="application/json" }
    $json = $null
    if ($Body) {
        $json = ($Body | ConvertTo-Json -Depth 6) ;
        $headers["Content-Type"] = "application/json"
    }
    Write-Verbose "API $Method $uri"
    if ($PSCmdlet.ShouldProcess($uri, "API $Method")) {
        # Splatting is used to conditionally add SkipCertificateCheck parameter
        $invokeRestMethodParams = @{
            Method = $Method
            Uri = $uri
            Headers = $headers
            ErrorAction = "Stop"
        }
        if ($json) { $invokeRestMethodParams.Body = $json }
        if ($SkipCertificateCheckParam) { $invokeRestMethodParams += $SkipCertificateCheckParam }

        return Invoke-RestMethod @invokeRestMethodParams
    }
}

function Get-NetBoxAllPages {
    param([string]$NetBoxUrl,[string]$ApiToken,[string]$Path,[hashtable]$Query,[switch]$IgnoreCertErrors)
    $page = 1
    $results = @()
    do {
        # PowerShell 5.1-compatible: build query without ternary
        $q = @{ page = $page }
        if ($null -ne $Query -and $Query.Count -gt 0) { $q += $Query }

        $resp = Invoke-NetBoxApi -Method GET -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path $Path -Query $q -IgnoreCertErrors:$IgnoreCertErrors

        if ($resp.PSObject.Properties.Name -contains 'results') {
            $results += $resp.results
            if ($resp.count) { $count = [int]$resp.count } else { $count = $results.Count }
        } else {
            $results += $resp
            $count = $results.Count
        }
        $page++
    } while (($results.Count -lt $count) -and $resp.next)
    return $results
}

function New-NetboxCustomField {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        [Parameter(Mandatory)] [string] $NetBoxUrl,
        [Parameter(Mandatory)] [string] $ApiToken,
        [Parameter(Mandatory)] [hashtable[]] $CustomFieldNames, # [{'name' = string, 'label' = string}]
        [string] $Group = "",
        [switch] $IsClonable = $false,
        [switch] $IgnoreCertErrors
    )

    $customFieldType = "text" # All specified fields are text fields

    foreach ($fieldName in $CustomFieldNames) {
        $name = $fieldName['name']
        $label = $fieldName['label']
        Write-Verbose "Attempting to create custom field: $name"
        

        $existingField = Get-NetboxCustomFieldByName -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -FieldName $name -IgnoreCertErrors:$IgnoreCertErrors

        if ($existingField) {
            Write-Verbose "Custom field '$name' already exists. Skipping creation."
            continue
        }

        Write-Verbose "Attempting to create custom field: $name (Label: $label)"

        $body = @{
            name = $name
            label = $label
            type = $customFieldType
            group = $Group
            object_types = @("dcim.device") # Apply to Devices and Virtual Machines
            is_clonable = $IsClonable.IsPresent
        }

        try {
            Invoke-NetBoxApi -Method POST -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path "/api/extras/custom-fields/" -Body $body -IgnoreCertErrors:$IgnoreCertErrors
            Write-Host "Successfully created custom field: $name"
        } catch {
            Write-Warning "Failed to create custom field '$name': $($_.Exception.Message)"
        }
    }
}

function Get-NetboxCustomFieldByName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $NetBoxUrl,
        [Parameter(Mandatory)] [string] $ApiToken,
        [Parameter(Mandatory)] [string] $FieldName,
        [switch] $IgnoreCertErrors
    )

    $query = @{ name = $FieldName }
    $customFields = Get-NetBoxAllPages -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path "/api/extras/custom-fields/" -Query $query -IgnoreCertErrors:$IgnoreCertErrors

    if ($customFields) {
        return $customFields | Where-Object { $_.name -eq $FieldName }
    }
    return $null
}

function Get-NetBoxSiteByName {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$SiteName)
    $roles = Get-NetBoxAllPages -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/sites/') -Query @{ name = $SiteName } -IgnoreCertErrors:$IgnoreCertErrors
    return ($roles | Select-Object -First 1).id
}

function Get-NetboxSite {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [Parameter(Mandatory)] [string] $SiteName)
    $id = Get-NetBoxSiteByName -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -SiteName $SiteName
    if (-not $id -and $CreateMissingSite) {
        Write-Verbose "Creating missing site: $SiteName"
        $created = Invoke-NetBoxApi -Method POST -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/sites/') -Body @{ name = $RoleName; slug = ($RoleName -replace '\s','-').ToLower() } -IgnoreCertErrors:$IgnoreCertErrors
        $id = $created.id
    }
    return $id
}

function Get-NetBoxDeviceRoleByName {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$RoleName)
    $roles = Get-NetBoxAllPages -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/device-roles/') -Query @{ name = $RoleName } -IgnoreCertErrors:$IgnoreCertErrors
    return ($roles | Select-Object -First 1).id
}

function Get-NetBoxDeviceRole {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$RoleName)
    $id = Get-NetBoxDeviceRoleByName -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -RoleName $RoleName
    if (-not $id -and $CreateMissingDeviceRoles) {
        Write-Verbose "Creating missing device role: $RoleName"
        $created = Invoke-NetBoxApi -Method POST -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/device-roles/') -Body @{ name = $RoleName; slug = ($RoleName -replace '\s','-').ToLower() } -IgnoreCertErrors:$IgnoreCertErrors
        $id = $created.id
    }
    return $id
}

function Get-NetBoxDeviceTypeByName {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$TypeName)
    $types = Get-NetBoxAllPages -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/device-types/') -Query @{ model = $TypeName } -IgnoreCertErrors:$IgnoreCertErrors
    return ($types | Select-Object -First 1).id
}

function Get-NetBoxDeviceType {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$TypeName)
    $id = Get-NetBoxDeviceTypeByName -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -TypeName $TypeName
    if (-not $id -and $CreateMissingDeviceTypes) {
        Write-Verbose "Creating missing device type: $TypeName"
        # Device type creation requires a manufacturer, which we get using Get-NetBoxManufacturer
        # This assumes $NetBoxManufacturerId is already resolved or will be resolved.
        $payload = @{ 
            model = $TypeName;
            slug = ($TypeName -replace '\s','-').ToLower();
            manufacturer = $NetBoxManufacturerId
        }
        $created = Invoke-NetBoxApi -Method POST -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/device-types/') -Body $payload -IgnoreCertErrors:$IgnoreCertErrors
        $id = $created.id
    }
    return $id
}

function Get-NetBoxManufacturerByName {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$ManufacturerName)
    $manufacturers = Get-NetBoxAllPages -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/manufacturers/') -Query @{ name = $ManufacturerName } -IgnoreCertErrors:$IgnoreCertErrors
    return ($manufacturers | Select-Object -First 1).id
}

function Get-NetBoxManufacturer {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$ManufacturerName)
    $id = Get-NetBoxManufacturerByName -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -ManufacturerName $ManufacturerName
    if (-not $id -and $CreateMissingManufacturers) {
        Write-Verbose "Creating missing manufacturer: $ManufacturerName"
        $created = Invoke-NetBoxApi -Method POST -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/manufacturers/') -Body @{ name = $ManufacturerName; slug = ($ManufacturerName -replace '\s','-').ToLower() } -IgnoreCertErrors:$IgnoreCertErrors
        $id = $created.id
    }
    return $id
}

function Get-NetBoxDeviceByName {
    param([Parameter(Mandatory)] [string] $NetBoxUrl, [Parameter(Mandatory)] [string] $ApiToken, [string]$DeviceName)
    $devices = Get-NetBoxAllPages -NetBoxUrl $NetBoxUrl -ApiToken $ApiToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/devices/') -Query @{ name = $DeviceName } -IgnoreCertErrors:$IgnoreCertErrors
    return ($devices | Select-Object -First 1)
}

Export-ModuleMember -Function @(
    'Get-PlainToken',
    'New-ApiUri',
    'Invoke-NetBoxApi',
    'Get-NetBoxAllPages',
    'Get-NetboxCustomFieldByName',
    'New-NetboxCustomField',
    'Get-NetBoxSiteByName',
    'Get-NetBoxSite',
    'Get-NetBoxDeviceRoleByName',
    'Get-NetBoxDeviceRole',
    'Get-NetBoxDeviceTypeByName',
    'Get-NetBoxDeviceType',
    'Get-NetBoxManufacturerByName',
    'Get-NetBoxManufacturer',
    'Get-NetBoxDeviceByName'
)
