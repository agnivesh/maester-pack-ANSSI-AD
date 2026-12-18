function Get-MtAnssiAdGhostAccount {
    <#
    .SYNOPSIS
    Sorts the constrained delegation targets of each account into held, unheld and unsettled.

    .DESCRIPTION
    Returns one object for each row that has msDS-AllowedToDelegateTo values (a row without any is
    left out, and the caller counts it as not assessed), with Name,
    DistinguishedName, Type (Computer when objectClass holds computer, otherwise User), Enabled
    ($null when userAccountControl was not read), Ghost (the targets that nobody holds) and
    Unsettled (an object with Account, Target and Reason for each target whose absence proves
    nothing), Assumed (how many targets with a port or an instance name count as held only through
    their HOST alias),
    from Get-MtAnssiAdDelegationTargetStatus. Targets that an account holds are left out.

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with sAMAccountName, objectClass, userAccountControl and
    msDS-AllowedToDelegateTo.

    .PARAMETER Registered
    The names held by accounts (Read-MtAnssiAdRegisteredSpn).

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping, or $null when it was not read.

    .PARAMETER DnsRoot
    The DNS name of the scanned domain.

    .PARAMETER SingleDomain
    Whether the scanned domain is the only domain of its forest.

    .EXAMPLE
    Get-MtAnssiAdGhostAccount -Row $rows -Registered $held -Mapping $map -DnsRoot $dns `
        -SingleDomain $true

    Returns the accounts with their unheld targets.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [hashtable] $Registered,
        [AllowNull()] [hashtable] $Mapping,
        [Parameter(Mandatory)] [string] $DnsRoot,
        [Parameter(Mandatory)] [bool] $SingleDomain
    )

    foreach ($item in $Row) {
        $targets = @($item.Attribute['msDS-AllowedToDelegateTo'] | Where-Object { $_ })
        if ($targets.Count -eq 0) { continue }
        $ghost = [System.Collections.Generic.List[string]]::new()
        $unsettled = [System.Collections.Generic.List[object]]::new()
        $assumed = 0
        $account = [string]@($item.Attribute['sAMAccountName'])[0]
        foreach ($target in $targets) {
            $status = Get-MtAnssiAdDelegationTargetStatus -ServicePrincipalName $target `
                -Registered $Registered -Mapping $Mapping -DnsRoot $DnsRoot `
                -SingleDomain $SingleDomain
            if ($status.Status -eq 'Unregistered') { $ghost.Add($target) }
            if ($status.Assumed) { $assumed++ }
            if ($status.Status -eq 'NotAssessed') {
                $unsettled.Add([pscustomobject]@{
                    Account = $account; Target = $target; Reason = $status.Reason })
            }
        }
        $kind = Get-MtAnssiAdDelegationAccountKind -Row $item
        [pscustomobject]@{
            Name = $account
            DistinguishedName = $item.DistinguishedName
            Type = $kind.Type; Enabled = $kind.Enabled
            Ghost = $ghost.ToArray(); Unsettled = $unsettled.ToArray(); Assumed = $assumed
        }
    }
}
