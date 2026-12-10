function Get-MtAnssiAdCurrentIdentity {
    <#
    .SYNOPSIS
    Names the identity that the pack's own LDAP connection binds as.

    .DESCRIPTION
    The pack binds with no credential, so the directory sees the identity running PowerShell. On
    Windows this returns the name of the logged-on Windows account, for example CONTOSO\alice.
    Elsewhere the bind uses the default Kerberos ticket of the local user, whose principal name
    the pack cannot read, so this names the local user and the system instead.

    .EXAMPLE
    Get-MtAnssiAdCurrentIdentity

    Returns 'CONTOSO\alice' on Windows, or 'local user alice on Linux (its default Kerberos
    ticket)' elsewhere.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($IsWindows) {
        return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
    $system = if ($IsMacOS) { 'macOS' } else { 'Linux' }
    return "local user $([Environment]::UserName) on $system (its default Kerberos ticket)"
}
