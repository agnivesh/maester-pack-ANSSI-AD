function Complete-MtAnssiAdPrivilegedAccount {
    <#
    .SYNOPSIS
    Finds the privileged groups in the index and fills the result of
    Get-MtAnssiAdPrivilegedAccount with the accounts they reach.

    .DESCRIPTION
    Looks the privileged groups up by SID. Administrators and Domain Admins exist in every
    domain: when one of them is missing the result gets a Reason and no account. Then resolves
    the closure and sets Account, Unresolved, UnknownPrimaryGroup, Gap (what the collected data
    lacks, from Get-MtAnssiAdPrivilegedListGap, such as a missing operator group) and Complete.
    Administrators or Domain Admins returned without members also count as unresolved
    (Get-MtAnssiAdUnreadCoreGroup), and so do privileged users that only the pack read
    (Get-MtAnssiAdUncollectedMember). Schema Admins or Enterprise Admins returned without members,
    and any nested group without members, is taken as empty, and EmptyNote, put before ReadNote,
    says so.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, MemberMap and DomainSid.

    .PARAMETER Domain
    The domain, as collected for the Domain category.

    .EXAMPLE
    Complete-MtAnssiAdPrivilegedAccount -Result $result -Domain $adState.Domain

    Returns the same object, filled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Result,

        [Parameter(Mandatory)]
        [object] $Domain
    )

    foreach ($sid in 'S-1-5-32-544', "$($Result.DomainSid)-512") {
        if ($null -eq $Result.Index.BySid[$sid]) {
            $Result.Reason = "The group $sid is not among the groups Maester returned: the " +
            'privileged accounts cannot be listed. A domain always holds it: the identity may ' +
            'lack read access.'
            return $Result
        }
    }

    $rootGroup = foreach ($sid in (Get-MtAnssiAdPrivilegedGroupSid -DomainSid $Result.DomainSid)) {
        $entry = $Result.Index.BySid[$sid]
        if ($null -ne $entry -and $entry.Kind -eq 'Group') { $entry.Item }
    }
    $closure = Resolve-MtAnssiAdPrivilegedClosure -RootGroup @($rootGroup) `
        -MemberMap $Result.MemberMap -Index $Result.Index
    $Result.Account = @($closure.Account)
    $Result.Group = @($closure.Group)
    $Result.Unresolved = @($closure.Unresolved) +
    @(Get-MtAnssiAdUnreadCoreGroup -Result $Result)
    $Result.Unresolved += @(Get-MtAnssiAdUncollectedMember -Result $Result)
    $Result.UnknownPrimaryGroup = $closure.UnknownPrimaryGroup +
    (Measure-MtAnssiAdUnknownPrimaryUser -Result $Result)
    $Result.EmptyNote = (Get-MtAnssiAdEmptyForestGroupNote -Result $Result) +
    (Format-MtAnssiAdEmptyNestedNote -Privileged $Result -Group $Result.Group `
            -Root @($rootGroup | ForEach-Object { [string]$_.DistinguishedName }))
    $Result.ReadNote = "$($Result.EmptyNote)$($Result.ReadNote)"
    $Result.Gap = @(Get-MtAnssiAdPrivilegedListGap -Result $Result -Domain $Domain)
    $Result.Complete = $Result.Unresolved.Count -eq 0 -and $Result.UnknownPrimaryGroup -eq 0 -and
    $Result.Gap.Count -eq 0
    Write-Verbose "Privileged accounts: $($Result.Account.Count), complete: $($Result.Complete)"
    return $Result
}
