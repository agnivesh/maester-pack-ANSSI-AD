function ConvertFrom-MtAnssiAdKeyCredentialTime {
    <#
    .SYNOPSIS
    Reads a FILETIME from the 8 bytes of a key credential entry, or nothing when it is not one.

    .DESCRIPTION
    MS-ADTS 2.2.20.6 gives the creation and last logon time as FILETIME. A value that is absent,
    not 8 bytes, or outside the range of a FILETIME gives $null: the time is only shown, so an
    unreadable one must not stop the check.

    .PARAMETER Bytes
    The bytes of the entry, or $null when the blob has none.

    .EXAMPLE
    ConvertFrom-MtAnssiAdKeyCredentialTime -Bytes $field[9]
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [AllowNull()] [byte[]] $Bytes
    )

    if ($null -eq $Bytes -or $Bytes.Length -ne 8) { return $null }
    try {
        return [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($Bytes, 0))
    } catch [System.ArgumentOutOfRangeException] {
        return $null
    }
}
