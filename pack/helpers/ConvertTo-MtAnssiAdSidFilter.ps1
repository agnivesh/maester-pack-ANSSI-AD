function ConvertTo-MtAnssiAdSidFilter {
    <#
    .SYNOPSIS
    Writes a SID as the escaped bytes that an LDAP filter on objectSid compares.

    .DESCRIPTION
    The directory compares objectSid as bytes, so a filter gives the binary SID (MS-DTYP 2.4.2.2)
    with every byte escaped as \xx (RFC 4515): (objectSid=\01\02\00...). Every byte is escaped,
    so the value cannot change the filter around it.

    Throws when the text is not a SID in decimal form: S-1, an authority below 2^48, and at most
    15 sub-authorities below 2^32.

    .PARAMETER Sid
    The SID in its string form, for example S-1-5-32-554.

    .EXAMPLE
    "(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid 'S-1-5-7'))"

    Returns (objectSid=\01\01\00\00\00\00\00\05\07\00\00\00).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Sid
    )

    $invalid = "'$Sid' is not a SID in the form S-1-<authority>-<sub-authority>..."
    if ($Sid -notmatch '^S-1-(\d{1,15})((?:-\d{1,10}){0,15})$') { throw $invalid }
    $authority = [uint64]$Matches[1]
    $parts = @($Matches[2] -split '-' | Where-Object { $_ } | ForEach-Object { [uint64]$_ })
    $tooLarge = @($parts | Where-Object { $_ -gt [uint32]::MaxValue })
    if ($authority -gt 0xFFFFFFFFFFFF -or $tooLarge.Count -gt 0) { throw $invalid }

    $bytes = [System.Collections.Generic.List[byte]]::new()
    $bytes.Add(1)
    $bytes.Add([byte]$parts.Count)
    foreach ($shift in 40, 32, 24, 16, 8, 0) {
        $bytes.Add([byte](($authority -shr $shift) -band 0xFF))
    }
    foreach ($part in $parts) { $bytes.AddRange([BitConverter]::GetBytes([uint32]$part)) }
    return -join @(foreach ($value in $bytes) { '\{0:x2}' -f $value })
}
