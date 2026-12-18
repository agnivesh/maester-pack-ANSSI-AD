function Get-MtAnssiAdAdminCountStatus {
    <#
    .SYNOPSIS
    Says what to do with one account that has an adminCount: report it, leave it out, or not
    assess it.

    .DESCRIPTION
    Returns one of:

    - Level3: adminCount 0, reported whatever the account is (ANSSI grade 3);
    - Exempt: adminCount 1 and the account is protected (its distinguished name is in
      Context.Exempt), is the krbtgt account (its SID is Context.KrbtgtSid), or is disabled;
    - Level1: adminCount 1, enabled, in no protected group (ANSSI grade 1);
    - Unassessed: its adminCount is not 0 or 1, or it has adminCount 1 and is not exempt but its
      enabled state was not read or Context.Doubt is true (the list of protected accounts may be
      incomplete).

    .PARAMETER Account
    The account of ConvertTo-MtAnssiAdAdminCountRow.

    .PARAMETER Context
    Exempt (a HashSet of distinguished names), KrbtgtSid, Index (the directory index, ByDn gives
    the SID) and Doubt.

    .EXAMPLE
    Get-MtAnssiAdAdminCountStatus -Account $account -Context $context

    Returns 'Level1', 'Level3', 'Exempt' or 'Unassessed'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Account,

        [Parameter(Mandatory)]
        [object] $Context
    )

    if ($null -eq $Account.AdminCount) { return 'Unassessed' }
    if ($Account.AdminCount -eq 0) { return 'Level3' }
    $sid = [string]$Context.Index.ByDn[$Account.DistinguishedName].Sid
    if ($Context.Exempt.Contains($Account.DistinguishedName) -or
        $sid -eq $Context.KrbtgtSid -or $Account.Enabled -eq $false) { return 'Exempt' }
    if ($null -eq $Account.Enabled -or $Context.Doubt) { return 'Unassessed' }
    return 'Level1'
}
