<#
.SYNOPSIS
    Synchronize DNS records from a Windows DNS server into NetBox (via NetBox DNS plugin REST API)
    with an interactive GUI preview (Out-GridView) to validate before pushing.

.DESCRIPTION
    - Enumerates PRIMARY zones only (authoritative on *this* server)
    - Handles Forward and Reverse zones (in-addr.arpa / ip6.arpa)
    - Supports A, AAAA, CNAME, PTR records (extendable)
    - Skips SOA/NS and system/underscore zones by default
    - Compares against NetBox DNS (zones + records) to show Create/Update/Skip actions
    - Lets you select what to push in a GUI grid before changes are sent

    NOTE: This script targets the popular NetBox DNS plugin by @peteeckel ("netbox-plugin-dns").
          Default API base is /api/plugins/netbox-dns. If your plugin uses a different slug/path,
          set -ApiBasePath accordingly (e.g. "/api/plugins/netbox_dns").

.REQUIREMENTS
    - Windows PowerShell 5.1+ (Out-GridView available) or PowerShell 7 with GraphicalTools module
    - RSAT DNS Server tools (DnsServer module) on the host running this script
    - NetBox with NetBox DNS plugin installed and an API token with write permission
    - You SHOULD configure the plugin to allow A records:
      in configuration.py: 
        PLUGINS_CONFIG = {
          'netbox_dns': {
            'tolerate_leading_underscore_types': ["TXT", "SRV", "SVCB", "TLSA", "CNAME", "DNAME", "MX", "A"],
          }
        }
      Documentation: https://github.com/peteeckel/netbox-plugin-dns/blob/main/docs/using_netbox_dns.md#validation-options

.EXAMPLE
    .\Sync-DnsToNetBox.ps1 -NetBoxUrl "https://netbox.seanblundy.com" -ApiToken (Read-Host "Token" -AsSecureString)

    # or set env var NETBOX_TOKEN and run without -ApiToken
    $env:NETBOX_TOKEN = "<token>"; .\Sync-DnsToNetBox.ps1

#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter()] [string] $NetBoxUrl    = "https://netbox.example.com",
    [Parameter()] [string] $ApiBasePath  = "/api/plugins/netbox-dns",
    [Parameter()] [string] $ApiToken,
    [Parameter()] [string] $DnsServer    = $env:COMPUTERNAME,
    [Parameter()] [switch] $IncludeSystemZones,
    [Parameter()] [string[]] $ZoneInclude,
    [Parameter()] [string[]] $ZoneExclude,
    [Parameter()] [switch] $CreateMissingZones,
    [Parameter()] [switch] $IgnoreCertErrors
)

#region --- Setup & helpers ---
if ($IgnoreCertErrors) {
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
    } catch {}
}

function Get-PlainToken {
    param([string]$Token,[securestring]$SecureToken)
    if ($Token) { return $Token }
    if ($SecureToken) { return (New-Object System.Net.NetworkCredential("", $SecureToken)).Password }
    if ($env:NETBOX_TOKEN) { return $env:NETBOX_TOKEN }
    throw "No API token provided. Pass -ApiToken <string> or set NETBOX_TOKEN env var."
}

$script:NetBoxToken = Get-PlainToken -Token $ApiToken -SecureToken $null 2>$null

function New-ApiUri {
    param([string]$Path,[hashtable]$Query)
    $base = $NetBoxUrl.TrimEnd('/') + $Path
    if ($Query -and $Query.Count) {
        $qs = ($Query.GetEnumerator() | ForEach-Object { "{0}={1}" -f [uri]::EscapeDataString($_.Key), [uri]::EscapeDataString([string]$_.Value) }) -join '&'
        return $base + "?" + $qs
    }
    return $base
}

function Invoke-NetBoxApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('GET','POST','PATCH','DELETE')] [string] $Method,
        [Parameter(Mandatory)] [string] $Path,
        [hashtable] $Query,
        [object] $Body
    )
    $uri = New-ApiUri -Path $Path -Query $Query
    $headers = @{ "Authorization" = "Token $script:NetBoxToken"; "Accept"="application/json" }
    $json = $null
    if ($Body) {
        $json = ($Body | ConvertTo-Json -Depth 6) ;
        $headers["Content-Type"] = "application/json"
    }
    Write-Verbose "API $Method $uri"
    if ($PSCmdlet.ShouldProcess($uri, "API $Method")) {
        return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -Body $json -ErrorAction Stop
    }
}

function Get-NetBoxAllPages {
    param([string]$Path,[hashtable]$Query)
    $page = 1
    $results = @()
    do {
        # PowerShell 5.1-compatible: build query without ternary
        $q = @{ page = $page }
        if ($null -ne $Query -and $Query.Count -gt 0) { $q += $Query }

        $resp = Invoke-NetBoxApi -Method GET -Path $Path -Query $q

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


function Get-NetBoxZoneId {
    param([string]$ZoneName)
    $zones = Get-NetBoxAllPages -Path ($ApiBasePath.TrimEnd('/') + '/zones/') -Query @{ name = $ZoneName }
    return ($zones | Select-Object -First 1).id
}

function Ensure-NetBoxZone {
    param([string]$ZoneName)
    $id = Get-NetBoxZoneId -ZoneName $ZoneName
    if (-not $id -and $CreateMissingZones) {
        $created = Invoke-NetBoxApi -Method POST -Path ($ApiBasePath.TrimEnd('/') + '/zones/') -Body @{ name = $ZoneName }
        $id = $created.id
    }
    return $id
}

function Get-NetBoxRecordsByNameType {
    param([int]$ZoneId,[string]$Name,[string]$Type)
    $q = @{ zone_id = $ZoneId; name = $Name; type = $Type }
    return Get-NetBoxAllPages -Path ($ApiBasePath.TrimEnd('/') + '/records/') -Query $q
}

function Normalize-RecordName {
    param([string]$Name)
    if (-not $Name -or $Name -eq '@' -or $Name -eq '.') { return '' }
    return $Name
}

#endregion

#region --- Collect DNS data ---

# Make sure the DnsServer module exists
if (-not (Get-Module -ListAvailable -Name DnsServer)) {
    throw "DnsServer module not found. Install RSAT DNS tools on this machine."
}
Import-Module DnsServer -ErrorAction Stop

$zones = Get-DnsServerZone -ComputerName $DnsServer -ErrorAction Stop | Where-Object { $_.ZoneType -eq 'Primary' }

if (-not $IncludeSystemZones) {
    $systemPatterns = '^(?:_msdcs\.|DomainDnsZones\.|ForestDnsZones\.|\d+\.in-addr\.arpa$|0\.0\.127\.in-addr\.arpa$)'
    $zones = $zones | Where-Object { $_.ZoneName -notmatch $systemPatterns }
}

if ($ZoneInclude) { $zones = $zones | Where-Object { $ZoneInclude -contains $_.ZoneName } }
if ($ZoneExclude) { $zones = $zones | Where-Object { $ZoneExclude -notcontains $_.ZoneName } }

if (-not $zones) { Write-Warning "No primary zones found matching filters."; return }

$recordTypesSupported = 'A','AAAA','CNAME','PTR'
$preview = New-Object System.Collections.Generic.List[object]

foreach ($z in $zones) {
    $zname = $z.ZoneName
    try {
        $rrs = Get-DnsServerResourceRecord -ComputerName $DnsServer -ZoneName $zname -ErrorAction Stop
    } catch {
        Write-Warning "Failed to read records for zone $zname : $_"; continue
    }

    foreach ($rr in $rrs) {
        if ($rr.RecordType -in @('SOA','NS')) { continue }
        if ($rr.RecordType -notin $recordTypesSupported) { continue }

        $name = Normalize-RecordName -Name $rr.HostName
        $ttl  = [int][Math]::Round($rr.TimeToLive.TotalSeconds)
        $type = [string]$rr.RecordType
        $value = $null

        switch ($type) {
            'A'     { $value = $rr.RecordData.IPv4Address.IPAddressToString }
            'AAAA'  { $value = $rr.RecordData.IPv6Address.IPAddressToString }
            'CNAME' { $value = $rr.RecordData.HostNameAlias }
            'PTR'   { $value = $rr.RecordData.PtrDomainName }
        }
        if (-not $value) { continue }

        # Look up (or create) zone in NetBox
        $zoneId = Ensure-NetBoxZone -ZoneName $zname
        $action = 'Create'
        $existingId = $null
        $existingTtl = $null

        if ($zoneId) {
            $existing = Get-NetBoxRecordsByNameType -ZoneId $zoneId -Name $name -Type $type
            if ($existing) {
                # try to match exact value
                $match = $existing | Where-Object { $_.value -eq $value }
                if ($match) {
                    $existingId = $match[0].id
                    $existingTtl = if ($match[0].ttl) { [int]$match[0].ttl } else { $null }
                    if (-not $existingTtl -or $existingTtl -eq $ttl) { $action = 'Skip' } else { $action = 'Update' }
                } else {
                    $existingId = $existing[0].id
                    $action = 'Update'
                }
            }
        } else {
            $action = if ($CreateMissingZones) { 'Create (Zone+Record)' } else { 'Blocked (Zone Missing)' }
        }

        $preview.Add([pscustomobject]@{
            Sync      = $action -ne 'Skip' -and $action -ne 'Blocked (Zone Missing)'
            Zone      = $zname
            ZoneId    = $zoneId
            Name      = $name
            Type      = $type
            Value     = $value
            TTL       = $ttl
            Action    = $action
            ExistingId= $existingId
        }) | Out-Null
    }
}

# Show preview & let the user pick what to push
$selected = $preview | Sort-Object Zone, Name, Type, Value | Out-GridView -Title "DNS → NetBox Preview (select rows to sync)" -PassThru
if (-not $selected) { Write-Host "No rows selected. Exiting."; return }

#endregion

#region --- Push changes ---

$created = 0; $updated = 0; $skipped = 0; $blocked = 0; $errors = 0

foreach ($row in $selected) {
    if ($row.Action -eq 'Skip') { $skipped++; continue }
    if ($row.Action -like 'Blocked*') { $blocked++; continue }
    if (-not $row.ZoneId) { $blocked++; continue }

    $payload = @{ zone = $row.ZoneId; name = $row.Name; type = $row.Type; value = $row.Value; ttl = $row.TTL }

    try {
        if ($row.ExistingId -and $row.Action -eq 'Update') {
            Invoke-NetBoxApi -Method PATCH -Path ($ApiBasePath.TrimEnd('/') + "/records/$($row.ExistingId)/") -Body $payload | Out-Null
            $updated++
        } else {
            Invoke-NetBoxApi -Method POST -Path ($ApiBasePath.TrimEnd('/') + '/records/') -Body $payload | Out-Null
            $created++
        }
    } catch {
        Write-Warning "Failed to push $($row.Type) $($row.Name) in $($row.Zone): $_"
        $errors++
    }
}

Write-Host ("Summary: Created={0} Updated={1} Skipped={2} Blocked={3} Errors={4}" -f $created,$updated,$skipped,$blocked,$errors)

#endregion
