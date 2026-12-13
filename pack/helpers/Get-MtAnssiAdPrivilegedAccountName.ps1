function Get-MtAnssiAdPrivilegedAccountName {
    <#
    .SYNOPSIS
    Collects the names by which a delegation target can name a service of a privileged account.

    .DESCRIPTION
    Returns Spn, a hashtable whose keys are the service principal names of the accounts, and
    Host, a hashtable whose keys are the host parts of their HOST/ names: the KDC maps cifs/,
    http/ and the other service classes of sPNMappings to HOST/, so a delegation to any of them
    on such a name reaches the account. Host also holds the DNS name and the short name of the
    computer accounts, whether or not they registered HOST/ names. The host part of another
    service principal name is left out: a service account names there the server it runs on,
    which need not be privileged. Hashtable keys ignore case, as the directory does.

    .PARAMETER Account
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    $names = Get-MtAnssiAdPrivilegedAccountName -Account $privileged.Account

    Returns the two lookups.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account
    )

    $hostName = @{}
    $spn = @{}
    foreach ($item in $Account) {
        $names = @()
        if ($item.Kind -eq 'Computer') { $names = @($item.Item.DnsHostName, $item.Item.Name) }
        foreach ($name in $item.Item.ServicePrincipalName) {
            if (-not $name) { continue }
            $spn[[string]$name] = $true
            if ($name -like 'HOST/*') {
                $names += Get-MtAnssiAdSpnHost -ServicePrincipalName $name
            }
        }
        foreach ($name in $names) {
            if ($name) { $hostName[[string]$name] = $true }
        }
    }
    return [pscustomobject]@{ Host = $hostName; Spn = $spn }
}
