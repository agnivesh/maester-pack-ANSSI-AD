function Test-MtAnssiAdBitLockerName {
    <#
    .SYNOPSIS
    Tells whether an object is named and placed like the BitLocker recovery data of a computer.

    .DESCRIPTION
    BitLocker stores it directly below the computer, under a name of 63 characters: the date, time
    and time zone of its creation followed by the recovery GUID in braces (Microsoft, "Backing Up
    BitLocker and TPM Recovery Information to AD DS"), such as
    2005-09-30T17:08:23-08:00{063EA4E1-220C-4293-BA01-4754620A96E7}. The plus sign of a time zone
    is escaped in a distinguished name, as \+ or \2B.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER ComputerDn
    The distinguished names of the computers read.

    .EXAMPLE
    Test-MtAnssiAdBitLockerName -DistinguishedName $dn -ComputerDn $set

    Returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $ComputerDn
    )

    $stamp = '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(-|\\?\+|\\2B)[0-9]{2}:[0-9]{2}'
    $guid = '\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}'
    return $DistinguishedName -match "^CN=$stamp$guid,(?<parent>.+)$" -and
    $ComputerDn.Contains($Matches['parent'])
}
