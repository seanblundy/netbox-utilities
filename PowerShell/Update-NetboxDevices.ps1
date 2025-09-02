<#
.SYNOPSIS
    Synchronize computer objects from Active Directory into NetBox.

.DESCRIPTION
    - Enumerates all computer objects in Active Directory.
    - Determines if a computer is a 'server' or 'workstation' based on its operating system.
    - Creates or updates devices in NetBox to match Active Directory computer objects.

.REQUIREMENTS
    - ActiveDirectory module for PowerShell.
    - NetBox with an API token with write permission for devices.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter()] [string] $NetBoxUrl    = "https://netbox.example.com",
    [Parameter()] [string] $ApiBasePath  = "/api",
    [Parameter()] [string] $ApiToken,
    [Parameter()] [string] $AdServer     = $env:USERDNSDOMAIN,
    [Parameter()] [string] $NetBoxSite                  = "default",
    [Parameter()] [string] $NetBoxDeviceRoleWorkstation = "Workstation",
    [Parameter()] [string] $NetBoxDeviceRoleServer      = "Server",
    [Parameter()] [string] $NetBoxDeviceStatus          = "Active",
    [Parameter()] [string] $NetBoxManufacturer          = "Generic",
    [Parameter()] [string] $NetBoxDeviceType            = "Virtual Machine",
    [Parameter()] [bool] $CreateMissingSite             = $true,
    [Parameter()] [bool] $CreateMissingDeviceRoles      = $true,
    [Parameter()] [bool] $CreateMissingManufacturers    = $true,
    [Parameter()] [bool] $CreateMissingDeviceTypes      = $true,
    [Parameter()] [bool] $CreateMissingCustomFields     = $true,
    [Parameter()] [switch] $IgnoreCertErrors
)

# Import Netbox Functions Module
Import-Module (Join-Path $PSScriptRoot "NetboxFunctions.psm1") -ErrorAction Stop

$script:NetBoxToken = Get-PlainToken -Token $ApiToken -SecureToken $null 2>$null

#region --- NetBox Helper Functions ---

# Custom field names to be created
$adCustomFields = @(
    @{
        name  = "ms_adds_description"
        label = "AD Description"
    },
    @{
        name  = "ms_adds_distinguishedName"
        label = "AD Distinguished Name"
    },
    @{
        name  = "ms_adds_objectGUID"
        label = "AD Object GUID"
    },
    @{
        name  = "ms_adds_objectSid"
        label = "AD Object SID"
    },
    @{
        name  = "ms_adds_operatingSystem"
        label = "AD Operating System"
    },
    @{
        name  = "ms_adds_samAccountName"
        label = "AD sAMAccountName"
    },
    @{
        name  = "ms_adds_servicePrincipalName"
        label = "AD Service Principal Name"
    }
)

foreach ($cf in $adCustomFields) {
    $cf_name = $cf['name']
    $cf_label = $cf['label']
    $NetBoxCustomField = Get-NetboxCustomFieldByName -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -FieldName $cf_name -IgnoreCertErrors:$IgnoreCertErrors
    if(-not $NetBoxCustomField) {
        if ($CreateMissingCustomFields) {
            Write-Verbose "Creating missing custom fields."
            $newCFParams = @{
                NetBoxUrl         = $NetBoxUrl
                ApiToken          = $script:NetBoxToken
                CustomFieldNames  = @(@{ name = $cf_name; label = $cf_label })
                IgnoreCertErrors  = $IgnoreCertErrors
                Group             = "Microsoft Active Directory"
            }

            New-NetboxCustomField @newCFParams
        } else {
            throw "Custom Field '$cf_name' not found and will not be created."
        }
    }
}

# Resolve NetBox IDs for static values
$NetBoxSiteId = Get-NetboxSite -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -SiteName $NetBoxSite
if(-not $NetBoxSiteId) { throw "Site '$NetBoxSiteId' not found and will not be created."}

$NetBoxDeviceRoleIdWorkstation = Get-NetBoxDeviceRole -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -RoleName $NetBoxDeviceRoleWorkstation
if (-not $NetBoxDeviceRoleIdWorkstation) { throw "NetBox Device Role '$NetBoxDeviceRoleWorkstation' not found and will not be created." }

$NetBoxDeviceRoleIdServer = Get-NetBoxDeviceRole -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -RoleName $NetBoxDeviceRoleServer
if (-not $NetBoxDeviceRoleIdServer) { throw "NetBox Device Role '$NetBoxDeviceRoleServer' not found and will not be created." }

$NetBoxManufacturerId = Get-NetBoxManufacturer -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -ManufacturerName $NetBoxManufacturer
if (-not $NetBoxManufacturerId) { throw "NetBox Manufacturer '$NetBoxManufacturer' not found and will not be created." }

$NetBoxDeviceTypeId = Get-NetBoxDeviceType -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -TypeName $NetBoxDeviceType
if (-not $NetBoxDeviceTypeId) { throw "NetBox Device Type '$NetBoxDeviceType' not found and will not be created." }

#region --- Active Directory Functions ---

function Get-ADComputerObjects {
    [CmdletBinding()]
    param(
        [string] $AdServer
    )
    Write-Verbose "Querying Active Directory for computer objects from $AdServer"
    try {
        # Requires ActiveDirectory module
        Import-Module ActiveDirectory -ErrorAction Stop
        return Get-ADComputer -Filter * -Properties Name, OperatingSystem, OperatingSystemServicePack, LastLogonDate, IPv4Address, DNSHostName, Description, DistinguishedName, ObjectGUID, ObjectSID, SamAccountName, ServicePrincipalName | Select-Object Name, OperatingSystem, OperatingSystemServicePack, LastLogonDate, IPv4Address, DNSHostName, Description, DistinguishedName, ObjectGUID, ObjectSID, SamAccountName, ServicePrincipalName
    } catch {
        throw "Failed to retrieve Active Directory computer objects: $($_.Exception.Message)"
    }
}

function Test-IsServerOS {
    param([string]$OperatingSystem)
    Write-Verbose "Checking OS '$OperatingSystem' for server keywords."
    if ($OperatingSystem -match "(Server|Windows 20)") {
        Write-Verbose "OS '$OperatingSystem' matched server keywords. Returning True."
        return $true
    } else {
        Write-Verbose "OS '$OperatingSystem' did not match server keywords. Returning False."
        return $false
    }
}

#endregion

#region --- Main Logic ---

$adComputers = Get-ADComputerObjects -AdServer $AdServer

if (-not $adComputers) {
    Write-Warning "No computer objects found in Active Directory."
    return
}

$preview = New-Object System.Collections.Generic.List[object]

foreach ($computer in $adComputers) {
    $deviceName = $computer.Name
    $isServer = Test-IsServerOS -OperatingSystem $computer.OperatingSystem
    $netboxDevice = Get-NetBoxDeviceByName -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -DeviceName $deviceName

    if($isServer) {
        $deviceRole = $NetBoxDeviceRoleServer
        $deviceRoleId = $NetBoxDeviceRoleIdServer
    } else {
        $deviceRole = $NetBoxDeviceRoleWorkstation
        $deviceRoleId = $NetBoxDeviceRoleIdWorkstation
    }

    $action = "Skip"
    $existingId = $null

    if ($netboxDevice) {
        $existingId = $netboxDevice.id
        # More detailed comparison could go here to determine if an update is truly needed.
        # For now, if it exists, assume we might need to update. If properties differ, set to 'Update'.
        # If we need to update, we'll set it to 'Update' later.
        # This is a simplified check for the preview.
        $action = "Update"
    } else {
        $action = "Create"
    }

    $preview.Add([pscustomobject]@{
        ComputerName    = $deviceName
        OperatingSystem = $computer.OperatingSystem
        IsServer        = $isServer
        NetBoxRole      = $deviceRole
        NetBoxRoleId    = $deviceRoleId
        IPv4Address     = $computer.IPv4Address
        DNSHostName     = $computer.DNSHostName
        Action          = $action
        ExistingId      = $existingId
    }) | Out-Null
}

$selected = $preview | Sort-Object ComputerName | Out-GridView -Title "Active Directory Computers > NetBox Preview (select rows to sync)" -PassThru
if (-not $selected) { Write-Host "No rows selected. Exiting."; return }

#endregion

#region --- Push changes (Placeholder) ---

$created = 0; $updated = 0; $skipped = 0; $errors = 0

foreach ($row in $selected) {
    if ($row.Action -eq 'Skip') { $skipped++; continue }
    if (-not $NetBoxDeviceTypeId -or -not $row.NetBoxRoleId) { 
        Write-Warning "Skipping $($row.ComputerName): Missing NetBox Device Type or Role ID."
        $errors++; continue 
    }

    $deviceRoleId = if ($row.IsServer) { $NetBoxDeviceRoleIdServer } else { $NetBoxDeviceRoleIdWorkstation }

    $payload = @{
        name = $row.ComputerName
        device_type = $NetBoxDeviceTypeId
        role = $row.NetBoxRoleId
        manufacturer = $NetBoxManufacturerId
        status = "active"
        site = $NetBoxSiteId
    }

    # Add custom fields if they exist in the AD object
    $payload.custom_fields = @{}

    if ($computer.Description) { $payload.custom_fields.Add("ms_adds_description", $computer.Description) }
    if ($computer.DistinguishedName) { $payload.custom_fields.Add("ms_adds_distinguishedName", $computer.DistinguishedName) }
    if ($computer.ObjectGUID) { $payload.custom_fields.Add("ms_adds_objectGUID", $computer.ObjectGUID.Guid.ToString()) }
    if ($computer.ObjectSID) { $payload.custom_fields.Add("ms_adds_objectSid", $computer.ObjectSID.Value) }
    if ($computer.OperatingSystem) { $payload.custom_fields.Add("ms_adds_operatingSystem", $computer.OperatingSystem) }
    if ($computer.SamAccountName) { $payload.custom_fields.Add("ms_adds_samAccountName", $computer.SamAccountName) }
    if ($computer.ServicePrincipalName) { $payload.custom_fields.Add("ms_adds_servicePrincipalName", ($computer.ServicePrincipalName -join ", ")) }

    try {
        if ($row.Action -eq 'Update') {
            Write-Verbose "Updating existing device $($row.ComputerName)"
            Invoke-NetBoxApi -Method PATCH -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -Path ($ApiBasePath.TrimEnd('/') + "/dcim/devices/$($row.ExistingId)/") -Body $payload -IgnoreCertErrors:$IgnoreCertErrors | Out-Null
            $updated++
        } elseif ($row.Action -eq 'Create') {
            Write-Verbose "Creating new device $($row.ComputerName)"
            Invoke-NetBoxApi -Method POST -NetBoxUrl $NetBoxUrl -ApiToken $script:NetBoxToken -Path ($ApiBasePath.TrimEnd('/') + '/dcim/devices/') -Body $payload -IgnoreCertErrors:$IgnoreCertErrors | Out-Null
            $created++
        }
    } catch {
        Write-Warning "Failed to $($row.Action) device $($row.ComputerName): $($_.Exception.Message)"
        $errors++
    }
}

Write-Host ("Summary: Created={0} Updated={1} Skipped={2} Errors={3}" -f $created,$updated,$skipped,$errors)

#endregion
