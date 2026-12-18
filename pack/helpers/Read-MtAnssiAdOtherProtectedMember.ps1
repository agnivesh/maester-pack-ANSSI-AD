function Read-MtAnssiAdOtherProtectedMember {
    <#
    .SYNOPSIS
    Reads the accounts of Replicator and Read-only Domain Controllers, which AdminSDHolder
    protects but ANSSI does not list as privileged.

    .DESCRIPTION
    Microsoft ("Appendix C: Protected Accounts and Groups in Active Directory") lists these two
    groups with the privileged groups of ANSSI. Active Directory sets adminCount to 1 on their
    members, so such an account is not an orphan. One search finds the accounts with adminCount 1
    that are in either group, directly or in a nested group, with the matching rule in chain
    (1.2.840.113556.1.4.1941). The chain rule does not see the primary group, so the accounts
    with primaryGroupID 521 are searched too: every read-only domain controller has Read-only
    Domain Controllers (RID 521) as its primary group. Replicator is a built-in group and cannot
    be a primary group.

    Unread is true, with a Reason, when a group was not among the collected groups (the other is
    still searched) or the search failed: the caller must not report an account that could be in
    them.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with Index and DomainSid.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Read-MtAnssiAdOtherProtectedMember -Evidence $evidence -Privileged $privileged `
        -SafeIdentity $context.SafeIdentity

    Returns Member (distinguished names), Unread and Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [object] $Privileged,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    $groups = [ordered]@{
        'Replicator'                   = 'S-1-5-32-552'
        'Read-only Domain Controllers' = "$($Privileged.DomainSid)-521"
    }
    $result = [pscustomobject]@{ Member = @(); Unread = $false; Reason = '' }
    $terms = [System.Collections.Generic.List[string]]::new()
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $groups.Keys) {
        $dn = [string]$Privileged.Index.BySid[$groups[$name]].Item.DistinguishedName
        if ($dn) {
            $value = ConvertTo-MtAnssiAdLdapFilterValue -Value $dn
            $terms.Add("(memberOf:1.2.840.113556.1.4.1941:=$value)")
        } else {
            $missing.Add($name)
        }
    }
    if ($missing.Count -gt 0) {
        $result.Unread = $true
        $result.Reason = "The group(s) $($missing -join ' and ') were not among the groups " +
        'Maester collected, so their members could not be read.'
    }
    $terms.Add('(primaryGroupID=521)')

    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -Attribute @('adminCount') `
                -Filter "(&(objectClass=user)(adminCount=1)(|$($terms -join '')))")
        $result.Member = [string[]]@($rows | ForEach-Object { [string]$_.DistinguishedName })
    } catch {
        $result.Unread = $true
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
            -Subject 'The members of Replicator and Read-only Domain Controllers'
    }
    return $result
}
