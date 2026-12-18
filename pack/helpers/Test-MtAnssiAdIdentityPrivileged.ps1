function Test-MtAnssiAdIdentityPrivileged {
    <#
    .SYNOPSIS
    Says whether the identity that runs the pack is one of the privileged accounts of the domain.

    .DESCRIPTION
    Compares the account name of the identity (the part after the backslash of DOMAIN\name, or the
    part before the @ of a user principal name) with the sAMAccountName of the privileged users,
    without regard to case. The domain part is not compared. An identity that does not look like
    a user account, or a list without users, gives $false. This is used to decide whether an
    empty search for an attribute that only privileged accounts may be able to read proves
    anything.

    .PARAMETER Identity
    The identity, as Get-MtAnssiAdCurrentIdentity returns it.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Test-MtAnssiAdIdentityPrivileged -Identity 'CONTOSO\admin' -Privileged $privileged
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string] $Identity,

        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $name = ($Identity -split '\\')[-1] -replace '@.*$', ''
    if (-not $name) { return $false }
    foreach ($account in @($Privileged.Account)) {
        if ($account.Kind -eq 'User' -and
            [string]$account.Item.SamAccountName -eq $name) {
            return $true
        }
    }
    return $false
}
