function Add-MtAnssiAdBuiltInAdministrator {
    <#
    .SYNOPSIS
    Adds the built-in Administrator account (RID 500) to a list of privileged accounts.

    .DESCRIPTION
    ANSSI asks that the password of the built-in Administrator account, used as a last resort,
    be changed at least every 3 years like those of the privileged accounts. The account is
    usually a member of Administrators already; when it is not in the list, it is added with
    the group 'Built-in Administrator (RID 500)'. Returns the list.

    Every domain has this account. When it is not among the users Maester collected, the list is
    returned unchanged and the result is marked incomplete: the account is added to Gap and
    Complete becomes false, so the check does not pass.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Add-MtAnssiAdBuiltInAdministrator -Privileged $privileged

    Returns the privileged accounts and the built-in Administrator.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $accounts = @($Privileged.Account)
    $entry = $Privileged.Index.BySid["$($Privileged.DomainSid)-500"]
    if ($null -eq $entry) {
        $Privileged.Gap = @($Privileged.Gap) +
        'the built-in Administrator (RID 500) was not returned'
        $Privileged.Complete = $false
        return $accounts
    }

    $dn = [string]$entry.Item.DistinguishedName
    foreach ($account in $accounts) {
        if ($account.DistinguishedName -eq $dn) { return $accounts }
    }
    return $accounts + [pscustomobject]@{
        DistinguishedName = $dn
        Kind              = $entry.Kind
        Item              = $entry.Item
        Group             = [string[]]@('Built-in Administrator (RID 500)')
        Link              = [string[]]@('BuiltInAdministrator')
    }
}
