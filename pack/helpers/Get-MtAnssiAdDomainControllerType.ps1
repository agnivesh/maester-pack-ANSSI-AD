function Get-MtAnssiAdDomainControllerType {
    <#
    .SYNOPSIS
    Returns whether a computer account is a writable or a read-only domain controller, or nothing.

    .DESCRIPTION
    The type is read from the first of three signs that answers, strongest first:

    1. The userAccountControl account flags, set when the server is promoted:
       PARTIAL_SECRETS_ACCOUNT (0x04000000) makes a ReadOnly controller, SERVER_TRUST_ACCOUNT
       (0x2000) a Writable one. PARTIAL_SECRETS_ACCOUNT wins when both are set.
    2. The domain controller entry (NTDS Settings object) that points to the computer: ReadOnly
       when its IsReadOnly is true (class nTDSDSARO), Writable otherwise.
    3. The primary group, which an administrator can change: 521 (Read-only Domain Controllers)
       makes a ReadOnly controller, 516 (Domain Controllers) a Writable one.

    A userAccountControl value that was not read is not taken as a cleared value: the next sign
    answers. Nothing is returned when no sign says domain controller.

    .PARAMETER Computer
    The computer account, as collected for the Computers category.

    .PARAMETER Entry
    The domain controller entry that points to the computer, or $null.

    .EXAMPLE
    Get-MtAnssiAdDomainControllerType -Computer $computer -Entry $null

    Returns Writable for a computer with userAccountControl 532480.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Computer,

        [AllowNull()]
        [object] $Entry
    )

    $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $Computer.UserAccountControl
    if ($null -ne $flags) {
        if (($flags -band 0x04000000) -ne 0) { return 'ReadOnly' }
        if (($flags -band 0x2000) -ne 0) { return 'Writable' }
    }

    if ($null -ne $Entry) {
        if ($Entry.IsReadOnly -eq $true) { return 'ReadOnly' }
        return 'Writable'
    }

    $typeByGroup = @{ 521 = 'ReadOnly'; 516 = 'Writable' }
    $group = 0
    $null = [int]::TryParse([string]$Computer.PrimaryGroupId, [ref]$group)
    return $typeByGroup[$group]
}
