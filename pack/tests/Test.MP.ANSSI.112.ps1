function Test-MtAnssiAdPrivilegedNotDelegated {
    <#
    .SYNOPSIS
    MP.ANSSI.112: Privileged user accounts should be marked as sensitive and cannot be delegated.

    .DESCRIPTION
    Fails when a privileged user account, enabled or disabled, including the built-in
    Administrator account (RID 500), lacks the NOT_DELEGATED flag (0x100000) in
    userAccountControl. Without this flag, authenticating to a host trusted for unconstrained
    Kerberos delegation causes the client to forward a copy of its TGT to that host, allowing an
    attacker who compromises the host to impersonate the privileged user. Setting NOT_DELEGATED
    prevents the KDC from issuing a forwardable TGT and blocks constrained delegation.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount), plus the built-in Administrator
    account (RID 500) even when removed from privileged groups. Computer accounts, managed
    service accounts, the domain krbtgt account (RID 502), and RODC krbtgt_<number> accounts
    are excluded.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or the flags of an account were not read.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedNotDelegated

    Returns $true when all privileged user accounts have NOT_DELEGATED set, $false when one
    lacks it, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.112.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.112',
        Title = 'Privileged user accounts should be marked as sensitive and cannot be delegated',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedNotDelegated'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $users = @(Add-MtAnssiAdBuiltInAdministrator -Privileged $privileged |
        Where-Object {
            $_.Kind -eq 'User' -and
            ([string]$_.Item.Sid.Value) -notmatch '-502$'
        })
    $rodcDns = Get-MtAnssiAdRodcKrbtgtDn -Account $users -Evidence $adState.ProtocolEvidence
    $accounts = @($users | Where-Object {
            -not $rodcDns.ContainsKey([string]$_.Item.DistinguishedName)
        })
    $split = Select-MtAnssiAdAccountFlag -Account $accounts -Flag 0x100000 -Absent
    $text = @{
        Scope  = 'privileged user accounts'
        Unread = 'their userAccountControl was not read'
        Pass   = "All $($accounts.Count) privileged user accounts are marked as sensitive and " +
        'cannot be delegated.'
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged user accounts do " +
        'not have the NOT_DELEGATED flag (0x100000) set. If one authenticates to a service ' +
        'trusted for unconstrained delegation, its TGT can be extracted and used to impersonate ' +
        'the account.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Password last set' = { Format-MtAnssiAdDate $_.Item.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.Item.LastLogonDate -NullText 'Unknown' }
        })
}