function Read-MtAnssiAdRegisteredSpn {
    <#
    .SYNOPSIS
    Reads which of the service principal names that an account of the domain holds.

    .DESCRIPTION
    Searches the domain with the filter (servicePrincipalName=name) of 25 names at a time, joined
    by or, so that the number of searches does not grow with the number of accounts. Returns a
    hashtable whose keys are every service principal name, in lower case, of the accounts found.
    Throws when a search fails: no caller may take that for names that nobody holds.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Name
    The service principal names to look for.

    .EXAMPLE
    Read-MtAnssiAdRegisteredSpn -Evidence $adState.ProtocolEvidence -Name 'host/app1.contoso.com'

    Returns the names the matching accounts hold.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Name
    )

    $held = @{}
    $unique = @($Name | Sort-Object -Unique)
    for ($start = 0; $start -lt $unique.Count; $start += 25) {
        $last = [Math]::Min($start + 24, $unique.Count - 1)
        $terms = foreach ($item in $unique[$start..$last]) {
            "(servicePrincipalName=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $item))"
        }
        $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -Filter "(|$($terms -join ''))" `
                -Attribute 'servicePrincipalName')
        foreach ($row in $rows) {
            foreach ($value in $row.Attribute['servicePrincipalName']) {
                if ($value) { $held[([string]$value).ToLowerInvariant()] = $true }
            }
        }
    }
    return $held
}
