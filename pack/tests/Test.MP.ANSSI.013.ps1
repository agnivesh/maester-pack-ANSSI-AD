function Test-MtAnssiAdDnsAdminsGroup {
    <#
    .SYNOPSIS
    ANSSI-AD-013: DnsAdmins should have only privileged members and be controlled only by
    privileged principals.

    .DESCRIPTION
    Fails when DnsAdmins has a member, direct, nested or through its primary group, that is not
    privileged, or when a principal outside the privileged set owns the group or holds a dangerous
    right on it. Members of DnsAdmins can make the DNS service, which usually runs on domain
    controllers, run code of their choice.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dnsadmins.

    .EXAMPLE
    Test-MtAnssiAdDnsAdminsGroup

    Returns $true when neither is the case, $false when one is, and $null when the test is
    skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.013.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.013',
        Title = 'DnsAdmins should have only privileged members and be controlled by them',
        Product = 'ad',
        Feature = 'groups',
        Area = 'privileged-access',
        ResourceType = 'Group',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1098',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDnsAdminsGroup'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $domainDn = $context.NamingContext.Domain
    $dnsAdmins = Get-MtAnssiAdDnsAdminsMember -Context $context
    if (-not $dnsAdmins.DistinguishedName) {
        return Write-MtAnssiAdNoDnsAdminsVerdict -State $adState -DomainDn $domainDn `
            -Gap $dnsAdmins.Gap
    }

    $read = Read-MtAnssiAdPermission -State $adState -Subject 'The permissions of DnsAdmins' `
        -DistinguishedName $dnsAdmins.DistinguishedName
    $members = @(foreach ($item in $dnsAdmins.Member) {
            [PSCustomObject]@{
                DistinguishedName = $dnsAdmins.DistinguishedName; Sid = $item.Sid
                Control = 'Member'; Level = 1; IsInherited = $false; Uncertain = $item.Uncertain
                Why = $item.Why
            }
        })
    $known = @(ConvertTo-MtAnssiAdGroupSecurity -Object $read.Object)
    $rights = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $known -Level 1)
    Write-Verbose "DnsAdmins: $($members.Count) members, $($rights.Count) dangerous rights"
    # An account whose primary group is DnsAdmins is found by a search alone.
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    # A failed read is a gap, so the note that the permissions were read is left out.
    $readNote = if ($read.Reason) { '' } else { $read.Note }
    $note = Join-MtAnssiAdNote -Evidence $context.Evidence `
        -Note $dnsAdmins.Note, $readNote, $listObject.Note
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding ($members + $rights) `
        -Object $read.Object -Gap $read.Reason, $dnsAdmins.Gap, $listObject.Gap `
        -ReadNote $note -Grade 1 -AllowNone:([bool]$read.Reason) -Text @{
            Scope = 'DnsAdmins groups'
            Risk  = 'A row with the right Member is a member of the group. Members can make the ' +
            'DNS service, usually on domain controllers, run code of their choice.'
            Pass  = 'DnsAdmins has no member outside the privileged set, and no principal ' +
            'outside that set holds a dangerous right on it.'
        }
}
