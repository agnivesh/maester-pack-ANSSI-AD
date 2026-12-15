function Test-MtAnssiAdPrivilegedMemberPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-033: Only privileged principals should control the privileged accounts and groups.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns a privileged account or group, or holds
    a dangerous right on it, such as resetting its password or adding a member.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object, or the list of privileged accounts that says what
    to check, was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_privileged_members_perm.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedMemberPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.033.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.033',
        Title = 'Only privileged principals should control the privileged accounts and groups',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1222.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedMemberPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'DomainControllers',
        'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $missing = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'DomainControllers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }
    $target = @($context.Privileged.Account | ForEach-Object { [string]$_.DistinguishedName }) +
    @($context.Privileged.Group) +
    @(Get-MtAnssiAdUnseenController -State $adState -WritableOnly `
            -DomainDn $context.NamingContext.Domain)
    $subject = 'The permissions of the privileged accounts and groups'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -DistinguishedName @($target | Sort-Object -Unique)
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object)
    Write-Verbose "Privileged objects: $($read.Object.Count), rights: $($findings.Count)"
    $writable = @($adState.DomainControllers | Where-Object { $_.IsReadOnly -ne $true })
    $gap = Format-MtAnssiAdControllerGap -DomainController $writable
    $note = "$($read.Note) $($context.ListNote)".Trim()
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $context.ListGap, $gap -ReadNote $note -Grade 1, 2 -Text @{
            Scope = 'privileged accounts and groups'
            Risk  = 'Such a right gives control of an administrator of the domain.'
        }
}
