function Get-MtAnssiAdCollectedGroupMember {
    <#
    .SYNOPSIS
    Returns the row of a collected account that is a member of a group, unless it is trusted.

    .DESCRIPTION
    The row has Member (the distinguished name), Sid, Uncertain and Why. Why is the reason of
    Get-MtAnssiAdTrusteeDoubt when the account may be privileged. An account whose SID was not
    read is uncertain, and has its distinguished name as Sid.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The entry of the account in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Get-MtAnssiAdCollectedGroupMember -Context $context -Entry $entry

    Returns one row, or nothing for a privileged account.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Entry
    )

    if ($Context.TrustedSid.Contains($Entry.Sid)) { return }
    $dn = [string]$Entry.Item.DistinguishedName
    if (-not $Entry.Sid) {
        return [pscustomobject]@{
            Member = $dn; Sid = $dn; Uncertain = $true; Why = 'Its SID was not read.' }
    }
    $why = Get-MtAnssiAdTrusteeDoubt -Context $Context -Sid $Entry.Sid
    return [pscustomobject]@{
        Member = $dn; Sid = $Entry.Sid; Uncertain = [bool]$why; Why = $why }
}
