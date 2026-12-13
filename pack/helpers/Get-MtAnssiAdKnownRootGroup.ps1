function Get-MtAnssiAdKnownRootGroup {
    <#
    .SYNOPSIS
    Finds the Enterprise Admins group of the forest root among the members not followed.

    .DESCRIPTION
    In a child domain, Administrators holds Enterprise Admins of the forest root by default. Its
    members cannot be read there, but who they are is known: the group is accepted, and every pass
    and every failure names the limit (Format-MtAnssiAdForestRootNote). It is recognised only by
    its SID, the SID of the forest root followed by 519, never by its name, which can be changed
    or imitated. The SIDs come from a second read of the member attribute of the groups that hold
    a member of another domain (Read-MtAnssiAdMemberReference). Any other member of another domain
    stays unresolved, and so does this one when its SID, or that of the root, is not known.

    Returns DistinguishedName, the names of the group (none in the forest root domain), and Gap,
    why a SID could not be read, for the list of Get-MtAnssiAdPrivilegedListGap.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Group and MemberMap.

    .PARAMETER Unresolved
    The distinguished names of the members that could not be followed.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdKnownRootGroup -Result $result -Unresolved $names -State $adState

    Returns CN=Enterprise Admins,CN=Users,DC=contoso,DC=com in the domain child.contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Unresolved,
        [Parameter(Mandatory)] [object] $State
    )

    $known = [pscustomobject]@{ DistinguishedName = [string[]]@(); Gap = [string[]]@() }
    $isChild = Test-MtAnssiAdChildDomain -Domain $State.Domain
    if (-not $isChild -or $Unresolved.Count -eq 0) { return $known }
    $domainDn = [string]$State.ProtocolEvidence.DefaultNamingContext
    if (-not $domainDn) {
        $known.Gap = @('the name of the domain is not known, so members of other domains cannot ' +
            'be told from its own')
        return $known
    }
    $outside = @($Unresolved | Where-Object {
            -not (Test-MtAnssiAdDnInDomain -DistinguishedName $_ -DomainDn $domainDn) })
    if ($outside.Count -eq 0) { return $known }

    $root = Get-MtAnssiAdForestRoot -State $State
    if (-not $root.Sid) {
        $known.Gap = @('the SID of the forest root is not known ' +
            "($(Get-MtSafeMarkdown $root.Reason))")
        return $known
    }
    try {
        $member = Read-MtAnssiAdMemberReference -Result $Result -Member $outside `
            -Evidence $State.ProtocolEvidence
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $known.Gap = @("the SIDs of members in other domains could not be read " +
            "($(Get-MtSafeMarkdown $message))")
        return $known
    }
    $known.DistinguishedName = [string[]]@($member | Where-Object {
            $_.Sid -eq "$($root.Sid)-519" -and $_.DistinguishedName -in $outside } |
            ForEach-Object { $_.DistinguishedName } | Sort-Object -Unique)
    return $known
}
