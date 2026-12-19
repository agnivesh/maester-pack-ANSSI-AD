function Test-MtAnssiAdMicrosoftDnsPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-029: Only privileged principals should control the MicrosoftDNS container.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns CN=MicrosoftDNS,CN=System of the
    domain, or holds a dangerous right on it. ANSSI says that accounts which may write this
    container can run code in the DNS service, usually on the domain controllers. DnsAdmins has
    the right by default: it is reported when the group has a member that is not privileged.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_msdns.

    .EXAMPLE
    Test-MtAnssiAdMicrosoftDnsPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.029.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.029',
        Title = 'Only privileged principals should control the MicrosoftDNS container',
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

    Write-Verbose 'Starting Test-MtAnssiAdMicrosoftDnsPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $subject = 'The permissions of the MicrosoftDNS container'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -DistinguishedName "CN=MicrosoftDNS,CN=System,$($context.NamingContext.Domain)"
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $dnsAdmins = Get-MtAnssiAdDnsAdminsMember -Context $context
    $rights = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object -Level 1 `
            -Rule @(Get-MtAnssiAdObjectRule -ServiceObject))
    $findings = @(Select-MtAnssiAdDnsAdminsRight -Row $rights -DnsAdmins $dnsAdmins `
            -Context $context)
    Write-Verbose "Rights on MicrosoftDNS: $($rights.Count), reported: $($findings.Count)"

    $note = "$($read.Note) $($dnsAdmins.Note)".Trim()
    if ($findings.Count -lt $rights.Count) {
        $note += ' DnsAdmins holds rights on the container by default; they are not reported ' +
        'because the group has no member outside the privileged set.'
    }
    # Members that may be missing matter only for a right of DnsAdmins.
    $isHeld = -not $dnsAdmins.Sid -or $dnsAdmins.Sid -in $rights.Sid
    $gap = @()
    if ($isHeld) {
        $listObject = Get-MtAnssiAdListObjectGap -State $adState
        $gap = $dnsAdmins.Gap, $listObject.Gap
        $note = "$note $($listObject.Note)".Trim()
    }
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $gap -ReadNote $note -Grade 1 -Text @{
            Scope = 'MicrosoftDNS containers'
            Risk  = 'They allow running code in the DNS service, usually on domain controllers.'
        }
}
