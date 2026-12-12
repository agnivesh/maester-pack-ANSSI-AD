function Get-MtAnssiAdPrivilegedListGap {
    <#
    .SYNOPSIS
    Says what the collected data lacks to list every privileged account.

    .DESCRIPTION
    Returns one clause for each sign that a privileged group or account was not returned:

    - a privileged group that the domain always holds is missing: the built-in operator groups and
      Domain Controllers in every domain, and Schema Admins and Enterprise Admins in the forest
      root domain (also when the root of the forest is unknown). Key Admins and Enterprise Key
      Admins may be absent: they come with Windows Server 2016;
    - a group has no SID, so it cannot be told from a privileged one;
    - no user account is privileged, although the built-in Administrator, which cannot be
      deleted, is a member of Administrators by default;
    - memberOf found a member that a group walked does not list
      (Format-MtAnssiAdHiddenMemberGap).

    Administrators and Domain Admins are checked by Complete-MtAnssiAdPrivilegedAccount.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, DomainSid,
    Account, Group and HiddenCount.

    .PARAMETER Domain
    The domain, as collected for the Domain category (DnsRoot, Forest).

    .EXAMPLE
    Get-MtAnssiAdPrivilegedListGap -Result $result -Domain $adState.Domain

    Returns the clauses, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [object] $Domain
    )

    $gaps = [System.Collections.Generic.List[string]]::new()
    $expected = @('S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551',
        "$($Result.DomainSid)-516")
    $isChild = $Domain.Forest -and $Domain.DnsRoot -and $Domain.Forest -ne $Domain.DnsRoot
    if (-not $isChild) { $expected += "$($Result.DomainSid)-518", "$($Result.DomainSid)-519" }

    $absent = @($expected | Where-Object { $null -eq $Result.Index.BySid[$_] })
    if ($absent.Count -gt 0) {
        $gaps.Add("privileged groups that the domain holds were not returned " +
            "($($absent -join ', '))")
    }

    $noSid = $Result.Index.NoSidGroup.Count
    if ($noSid -gt 0) {
        $gaps.Add("$noSid groups were returned without their SID and may be privileged")
    }

    if (@($Result.Account | Where-Object { $_.Kind -eq 'User' }).Count -eq 0) {
        $gaps.Add('no privileged user account was found, although the built-in Administrator is ' +
            'one by default')
    }
    $hidden = Format-MtAnssiAdHiddenMemberGap -Privileged $Result -Group $Result.Group
    if ($hidden) { $gaps.Add($hidden) }
    return [string[]]$gaps.ToArray()
}
