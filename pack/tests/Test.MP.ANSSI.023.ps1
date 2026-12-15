function Test-MtAnssiAdDcPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-023: Only privileged principals should control the domain controller objects.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns the computer object of a domain
    controller, or holds a dangerous right on it. On a read-only domain controller (RODC),
    managedBy names a local administrator: a manager who is not privileged is a finding, and the
    right to write the attribute is as severe as full control.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_dc.

    .EXAMPLE
    Test-MtAnssiAdDcPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.023.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.023',
        Title = 'Only privileged principals should control the domain controller objects',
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

    Write-Verbose 'Starting Test-MtAnssiAdDcPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'DomainControllers')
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

    $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    $subject = 'The permissions of the domain controller objects'
    $unseen = @(Get-MtAnssiAdUnseenController -State $adState `
            -DomainDn $context.NamingContext.Domain)
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -DistinguishedName (@($controllers | ForEach-Object { $_.DistinguishedName }) + $unseen) `
        -Attribute 'userAccountControl', 'managedBy'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $controllers = @(Get-MtAnssiAdReadController -Object $read.Object `
            -Computer @($controllers | ForEach-Object { $_.Computer }) `
            -DomainController $adState.DomainControllers)
    $rights = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object `
            -Rule @(Get-MtAnssiAdAceRule; Get-MtAnssiAdRevealRule))
    $lookup = Get-MtAnssiAdSidByDn -User $adState.Users -Computer $adState.Computers `
        -Group $adState.Groups
    Add-MtAnssiAdRootTrustee -Context $context -Sid @($controllers |
            Where-Object { $_.Type -eq 'ReadOnly' } |
            ForEach-Object { $lookup[[string]$_.Computer.ManagedBy].Sid } |
            Where-Object { $_ })
    $findings = @(Get-MtAnssiAdRodcControl -Controller $controllers -Row $rights `
            -Lookup $lookup -TrustedSid $context.TrustedSid)
    Write-Verbose "Domain controllers: $($controllers.Count), rights: $($findings.Count)"
    $gap = Format-MtAnssiAdControllerGap -DomainController $adState.DomainControllers
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $gap -ReadNote $read.Note -Grade 1, 2 -Text @{
            Scope = 'domain controller objects'
            Risk  = 'Control of a domain controller gives the secrets of every account it holds.'
        }
}
