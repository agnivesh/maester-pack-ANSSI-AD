function Get-MtAnssiAdDomainController {
    <#
    .SYNOPSIS
    Finds the computer accounts of the domain controllers of the domain.

    .DESCRIPTION
    A computer account is a domain controller when its userAccountControl has
    PARTIAL_SECRETS_ACCOUNT or SERVER_TRUST_ACCOUNT, when a domain controller entry of the
    configuration partition points to it through its server reference, or when its primary group
    is Domain Controllers (516) or Read-only Domain Controllers (521). The order in which these
    signs decide between Writable and ReadOnly is given by Get-MtAnssiAdDomainControllerType.

    The entries of read-only domain controllers (class nTDSDSARO, a subclass of nTDSDSA) are
    collected with the writable ones; their IsReadOnly is true. The collector reports IsReadOnly
    as false when it cannot read it, so an unreadable read-only entry looks writable.

    The computer accounts are read in one plain loop: directories can hold hundreds of thousands of
    computers and a script block per account is several times slower.

    Domain controller entries of other domains of the forest have no computer account in the
    collected data and are not returned.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdDomainController -Computer $computers -DomainController $entries

    Returns one object per domain controller with its Type (Writable or ReadOnly), the
    DistinguishedName and Computer account, the DomainController entry that points to it or null,
    and the EntryType (Writable, ReadOnly, or null without an entry).
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $entryByComputer = @{}
    foreach ($entry in $DomainController) {
        $reference = [string]$entry.ServerReference
        if ($reference) {
            $entryByComputer[$reference] = $entry
        }
    }

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Computer) {
        $distinguishedName = [string]$item.DistinguishedName
        $entry = $null
        if ($distinguishedName) { $entry = $entryByComputer[$distinguishedName] }

        $type = Get-MtAnssiAdDomainControllerType -Computer $item -Entry $entry
        if (-not $type) { continue }

        $entryType = $null
        if ($null -ne $entry) {
            $entryType = if ($entry.IsReadOnly -eq $true) { 'ReadOnly' } else { 'Writable' }
        }
        $found.Add([PSCustomObject]@{
                Type              = $type
                DistinguishedName = $item.DistinguishedName
                Computer          = $item
                DomainController  = $entry
                EntryType         = $entryType
            })
    }

    Write-Verbose "Domain controller computer accounts found: $($found.Count)"
    return $found.ToArray()
}
