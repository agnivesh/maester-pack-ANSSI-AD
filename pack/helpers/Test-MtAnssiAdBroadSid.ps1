function Test-MtAnssiAdBroadSid {
    <#
    .SYNOPSIS
    Tells whether a SID stands for ordinary accounts in general, never for an administrator.

    .DESCRIPTION
    Returns $true for Everyone, Anonymous Logon, Authenticated Users, Network, Interactive, the
    built-in Users, Guests and Pre-Windows 2000 Compatible Access groups, and for the Guest
    account (501), Domain Users (513), Domain Guests (514) and Domain Computers (515) of any
    domain. A dangerous right of one of these is a finding even when the list of privileged
    accounts is incomplete.

    .PARAMETER Sid
    The SID to test.

    .EXAMPLE
    Test-MtAnssiAdBroadSid -Sid 'S-1-5-11'

    Returns $true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Sid
    )

    return $Sid -in @('S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-2', 'S-1-5-4', 'S-1-5-32-545',
        'S-1-5-32-546', 'S-1-5-32-554') -or $Sid -match '^S-1-5-21-\d+-\d+-\d+-(501|513|514|515)$'
}
