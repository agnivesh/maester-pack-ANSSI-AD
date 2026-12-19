function Test-MtAnssiAdAnonymousDomainRead {
    <#
    .SYNOPSIS
    Additional check 111: Anonymous users and the right to read the domain.

    .DESCRIPTION
    Fails when the permissions of the domain object grant Anonymous Logon (S-1-5-7) a right to
    read: attributes, the list of the contents, or an extended right. With it, somebody without an
    account can list the users, the groups and the password policy of the domain over the Security
    Account Manager protocol (SAMR), as through the Pre-Windows 2000 Compatible Access group, which
    ANSSI-AD-039 judges. The result also says whether dSHeuristics allows anonymous LDAP.

    Only the domain object is read, with the pack's own LDAP search, as the identity running
    Maester; the result names that identity. The test is skipped when the object or its permissions
    were not returned.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdAnonymousDomainRead

    Returns $true when Anonymous Logon has no such right, $false when it has one, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.111.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.111',
        Title = 'Anonymous users should not be able to read the domain',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'access-control',
        ResourceType = 'Permission',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1087.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdAnonymousDomainRead'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'ProtocolEvidence', 'RootDSE'
    $domainDn = [string]$adState.RootDSE.DefaultNamingContext
    if (-not $reason -and -not $domainDn) {
        $reason = 'The RootDSE does not name the domain to read the permissions from.'
    }
    if (-not $reason) {
        $read = Read-MtAnssiAdPermission -State $adState -DistinguishedName $domainDn `
            -Subject 'The permissions of the domain object'
        $reason = $read.Reason
    }
    if (-not $reason -and $null -eq $read.Object[0].Ace) {
        $reason = 'The permissions of the domain object were not assessed: ' +
        "$(Get-MtSafeMarkdown ([string]$read.Object[0].Problem)) $($read.Note)"
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $rights = @(Get-MtAnssiAdAnonymousReadRight -Ace $read.Object[0].Ace)
    Write-Verbose "Rights of Anonymous Logon on the domain object: $($rights.Count)"
    if ($rights.Count -eq 0) {
        Add-MtTestResultDetail -Result ('The permissions of the domain object give Anonymous ' +
            "Logon no right to read. $($read.Note)")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $rights -Column ([ordered]@{
            'Object'     = { $domainDn }
            'Right'      = { $_.Right }
            'Applies to' = { $_.AppliesTo }
            'Inherited'  = { if ($_.IsInherited) { 'Yes' } else { 'No' } }
        })
    Add-MtTestResultDetail -Result ("$($rights.Count) entries in the permissions of the domain " +
        'object let Anonymous Logon read. Somebody without an account who reaches a domain ' +
        'controller can list users, groups and the password policy, unless the controller refuses ' +
        'anonymous connections, which was not read. ' +
        "$(Format-MtAnssiAdAnonymousLdapNote -State $adState) $($read.Note)`n`n$table")
    return $false
}
