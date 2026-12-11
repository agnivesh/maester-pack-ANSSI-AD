function Get-MtAnssiAdRodcRevealRisk {
    <#
    .SYNOPSIS
    Finds the entries of each RODC reveal list whose RID is lower than 1000.

    .DESCRIPTION
    The msDS-RevealOnDemandGroup list of a read-only domain controller (RODC) names the accounts
    and groups whose secrets it may cache. ANSSI asks that it holds no group whose RID is lower
    than 1000, the range of the built-in, usually privileged, accounts and groups. The Allowed
    RODC Password Replication Group (domain RID 571) is the default entry of the list and is
    accepted; ANSSI-AD-067 checks its members.

    Each entry is resolved with Resolve-MtAnssiAdSid. Returns one object per RODC with Name,
    DistinguishedName, Read (whether the search returned the RODC), Empty (the RODC was returned
    without any entry: Windows puts the Allowed RODC Password Replication Group in the list when
    it installs an RODC, and an empty list cannot be told from an attribute the identity cannot
    read), Risky (the
    entries with a RID below 1000, as 'name (SID)') and Unresolved (the number of entries without
    a SID).

    .PARAMETER Controller
    The read-only domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdRodc with msDS-RevealOnDemandGroup.

    .PARAMETER Lookup
    The lookup returned by Get-MtAnssiAdSidByDn.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Get-MtAnssiAdRodcRevealRisk -Controller $rodcs -Row $rows -Lookup $lookup -DomainSid $sid

    Returns one object per RODC.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [hashtable] $Lookup,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $allowedGroup = "$DomainSid-571"
    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }

    foreach ($item in $Controller) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $entries = @()
        if ($null -ne $read) {
            $entries = @(Resolve-MtAnssiAdSid -Lookup $Lookup `
                    -DistinguishedName $read.Attribute['msDS-RevealOnDemandGroup'])
        }
        [pscustomobject]@{
            Name              = $item.Computer.Name
            DistinguishedName = $item.DistinguishedName
            Read              = $null -ne $read
            Empty             = $null -ne $read -and $entries.Count -eq 0
            Risky             = @($entries | Where-Object {
                    $null -ne $_.Rid -and $_.Rid -lt 1000 -and $_.Sid -ne $allowedGroup
                } | ForEach-Object { "$($_.Name) ($($_.Sid))" })
            Unresolved        = @($entries | Where-Object { $null -eq $_.Sid }).Count
        }
    }
}
