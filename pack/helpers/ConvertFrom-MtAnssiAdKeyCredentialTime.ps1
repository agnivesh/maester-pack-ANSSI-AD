function ConvertFrom-MtAnssiAdKeyCredentialTime {
    <#
    .SYNOPSIS
    Reads a time from the 8 bytes of a key credential entry, or nothing when it cannot be read.

    .DESCRIPTION
    MS-ADTS 2.2.20.6 gives the creation and last logon time as FILETIME, and lists only the
    source AD (0). For a key from another source (Entra ID) the DSInternals project, which reads
    and writes these values, uses the .NET DateTime binary format (DateTime.ToBinary), and the
    pack follows it: source 0 is a FILETIME, any other source the binary format. A value of 0
    (no time was recorded), an absent value, one that is not 8 bytes and one outside the range
    of its format give $null: the time is only shown, so an unreadable one must not stop the
    check.

    .PARAMETER Bytes
    The bytes of the entry, or $null when the blob has none.

    .PARAMETER Source
    The KeySource of the key, or $null when the blob has none (read as AD).

    .EXAMPLE
    ConvertFrom-MtAnssiAdKeyCredentialTime -Bytes $field[9] -Source 1
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [AllowNull()] [byte[]] $Bytes,
        [AllowNull()] [object] $Source = 0
    )

    if ($null -eq $Bytes -or $Bytes.Length -ne 8) { return $null }
    $ticks = [BitConverter]::ToInt64($Bytes, 0)
    if ($ticks -eq 0) { return $null }
    try {
        if ($null -eq $Source -or $Source -eq 0) { return [datetime]::FromFileTimeUtc($ticks) }
        return [datetime]::FromBinary($ticks).ToUniversalTime()
    } catch [System.ArgumentException] {
        return $null
    }
}
