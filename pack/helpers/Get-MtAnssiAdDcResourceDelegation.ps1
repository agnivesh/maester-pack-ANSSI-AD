function Get-MtAnssiAdDcResourceDelegation {
    <#
    .SYNOPSIS
    Finds the domain controllers, krbtgt accounts and other privileged accounts on which
    resource-based constrained delegation is configured.

    .DESCRIPTION
    Resource-based constrained delegation is configured on the target account, in its
    msDS-AllowedToActOnBehalfOfOtherIdentity attribute, a security descriptor that lists the
    accounts allowed to delegate to it. Returns one object for each row whose distinguished name
    is that of a domain controller (compared without regard to case), whose sAMAccountName is
    krbtgt or krbtgt_ followed by a number (the krbtgt account of a read-only domain controller,
    as Windows names it), or whose distinguished name is a privileged account, when its security
    descriptor has at least one effective Allow ACE. Empty or deny-only DACLs are ignored.
    A row whose descriptor is missing or unparseable, or whose only Allow ACEs could not be
    settled against an earlier group Deny entry, or a row that is no domain controller and
    whose sAMAccountName was not read with an effective Allow ACE, is returned with Type $null.
    A row with a settled Allow ACE keeps its Type even when another Allow ACE on the same
    descriptor is unsettled; its UnassessedReason ('DenyGroup') says so.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName and, as bytes,
    msDS-AllowedToActOnBehalfOfOtherIdentity.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER PrivilegedAccount
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount. A row with the
    distinguished name of one is returned too; its Type names the privileged groups.

    .PARAMETER TrusteeName
    A hashtable from SID to display name, as returned by Get-MtAnssiAdTrusteeName.

    .EXAMPLE
    Get-MtAnssiAdDcResourceDelegation -Row $rows -Controller $controllers

    Returns Name, DistinguishedName, Type, AllowedPrincipals, UnassessedReason and Size for each
    privileged target, and for each object that could not be assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $PrivilegedAccount,

        [hashtable] $TrusteeName = @{}
    )

    $typeByDn = Get-MtAnssiAdDelegationTargetType -Controller $Controller `
        -PrivilegedAccount $PrivilegedAccount

    foreach ($item in $Row) {
        $name = [string]@($item.Attribute['sAMAccountName'])[0]
        $type = $typeByDn[[string]$item.DistinguishedName]
        if (-not $type) {
            if ($name -match '^krbtgt(_[0-9]+)?\z') { $type = 'krbtgt account' }
            elseif ($name) { continue }
        }

        $sd = Get-MtAnssiAdResourceDelegationPrincipal `
            -Value $item.Attribute['msDS-AllowedToActOnBehalfOfOtherIdentity'] `
            -TrusteeName $TrusteeName
        if (-not $sd.Parsed) {
            $type = $null
            $reason = if ($sd.Unsettled) { 'DenyGroup' } else { 'Descriptor' }
        } elseif ($sd.Principal.Count -eq 0) {
            if (-not $sd.Unsettled) { continue }
            $type = $null
            $reason = 'DenyGroup'
        } else {
            $reason = if ($sd.Unsettled) { 'DenyGroup' } else { 'Name' }
        }

        [pscustomobject]@{
            Name              = $name
            DistinguishedName = $item.DistinguishedName
            Type              = $type
            AllowedPrincipals = $sd.Principal
            UnassessedReason  = $reason
            Size              = @($item.Attribute['msDS-AllowedToActOnBehalfOfOtherIdentity'] |
                    ForEach-Object { $_.Length } | Measure-Object -Sum).Sum
        }
    }
}
