function Get-MtAnssiAdTrusteeName {
    <#
    .SYNOPSIS
    Builds the names under which a result shows the trustees of rights.

    .DESCRIPTION
    Returns a hashtable from SID to name: the account name (or the name) of each collected user,
    computer and group, and the usual names of Everyone, Authenticated Users and Anonymous
    Logon. A SID that is not in it, for example of a deleted account or of another domain, is
    shown as it is. The names come from the directory: escape them outside a table.

    .PARAMETER Principal
    The collected users, computers and groups.

    .EXAMPLE
    $name = Get-MtAnssiAdTrusteeName -Principal $context.Principal

    Returns 'Everyone' in $name['S-1-1-0'].
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Principal
    )

    $name = @{
        'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-7' = 'Anonymous Logon'
    }
    foreach ($item in $Principal) {
        $label = [string]$item.SamAccountName
        if (-not $label) { $label = [string]$item.Name }
        # Read directly: a call for each of hundreds of thousands of principals takes seconds.
        $sid = [string]$item.Sid.Value
        if (-not $sid) { $sid = ConvertFrom-MtAnssiAdSidValue -Value $item.Sid }
        if ($sid -and $label) { $name[$sid] = $label }
    }
    return $name
}
