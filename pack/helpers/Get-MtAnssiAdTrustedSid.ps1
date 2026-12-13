function Get-MtAnssiAdTrustedSid {
    <#
    .SYNOPSIS
    Builds the set of SIDs whose rights on sensitive objects are expected.

    .DESCRIPTION
    Returns a case-insensitive set with:

    - the privileged groups of ANSSI (Get-MtAnssiAdPrivilegedGroupSid), and the accounts and
      groups in them, reached without passing through a group of ordinary accounts
      (Get-MtAnssiAdTrustedReach);
    - the principals to which Windows grants rights by default: Local System (S-1-5-18),
      Enterprise Domain Controllers (S-1-5-9), Principal Self (S-1-5-10), Administrators
      (S-1-5-32-544), and Domain Admins (512), Domain Controllers (516), Key Admins (526) and
      Enterprise Key Admins (527, which adprep also wrote with the SID of a child domain) of the
      domain;
    - Enterprise Read-only Domain Controllers (498), Domain Admins, Domain Controllers, Schema
      Admins (518), Enterprise Admins (519) and Enterprise Key Admins of the forest root
      domain, when its SID is known. These groups of another forest are never trusted.

    Read-only Domain Controllers (521) is not in the set: ANSSI does not name it among the
    privileged groups and Windows grants it no dangerous right by default.

    A SID that stands for ordinary accounts (Test-MtAnssiAdBroadSid) is never in the set.

    .PARAMETER Reach
    The result of Get-MtAnssiAdTrustedReach.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .EXAMPLE
    Get-MtAnssiAdTrustedSid -Reach $reach -DomainSid $sid -ForestRootSid $rootSid

    Returns the trusted SIDs.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]], [object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Reach,

        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ForestRootSid
    )

    $trusted = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('S-1-5-18', 'S-1-5-9', 'S-1-5-10', 'S-1-5-32-544'),
        [System.StringComparer]::OrdinalIgnoreCase)
    $trusted.UnionWith([string[]]@(Get-MtAnssiAdPrivilegedGroupSid -DomainSid $DomainSid))
    $trusted.UnionWith([string[]]@($Reach.Sid))
    if ($ForestRootSid) {
        foreach ($rid in 498, 512, 516, 518, 519, 527) {
            $null = $trusted.Add("$ForestRootSid-$rid")
        }
    }
    return , $trusted
}
