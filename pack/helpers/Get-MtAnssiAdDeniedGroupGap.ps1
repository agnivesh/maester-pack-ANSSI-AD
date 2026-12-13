function Get-MtAnssiAdDeniedGroupGap {
    <#
    .SYNOPSIS
    Finds the default members missing from the Denied RODC Password Replication Group.

    .DESCRIPTION
    ANSSI requires the Denied RODC Password Replication Group (domain RID 572) to hold Domain
    Controllers (516), Read-only Domain Controllers (521), Group Policy Creator Owners (520),
    Domain Admins (512), Cert Publishers (517), the krbtgt account (502), Schema Admins (518) and
    Enterprise Admins (519). Schema Admins and Enterprise Admins exist only in the forest root
    domain, so their SID starts with the SID of that domain. They are left out when it is not
    known.

    Returns one object with Name, Rid and Sid for each expected member whose SID is not among
    the given member SIDs, in the order above.

    .PARAMETER MemberSid
    The SIDs of the direct members of the group.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .EXAMPLE
    Get-MtAnssiAdDeniedGroupGap -MemberSid $sids -DomainSid $sid -ForestRootSid $rootSid

    Returns the missing default members.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [string[]] $MemberSid,

        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string] $ForestRootSid
    )

    $expected = [System.Collections.Generic.List[object]]::new()
    $expected.Add(@{ Rid = 516; Name = 'Domain Controllers' })
    $expected.Add(@{ Rid = 521; Name = 'Read-only Domain Controllers' })
    $expected.Add(@{ Rid = 520; Name = 'Group Policy Creator Owners' })
    $expected.Add(@{ Rid = 512; Name = 'Domain Admins' })
    $expected.Add(@{ Rid = 517; Name = 'Cert Publishers' })
    $expected.Add(@{ Rid = 502; Name = 'krbtgt' })
    if ($ForestRootSid) {
        $expected.Add(@{ Rid = 518; Name = 'Schema Admins'; Domain = $ForestRootSid })
        $expected.Add(@{ Rid = 519; Name = 'Enterprise Admins'; Domain = $ForestRootSid })
    }

    $missing = foreach ($item in $expected) {
        $domain = if ($item.Domain) { $item.Domain } else { $DomainSid }
        $sid = "$domain-$($item.Rid)"
        if ($MemberSid -notcontains $sid) {
            [pscustomobject]@{ Name = $item.Name; Rid = $item.Rid; Sid = $sid }
        }
    }

    return @($missing)
}
