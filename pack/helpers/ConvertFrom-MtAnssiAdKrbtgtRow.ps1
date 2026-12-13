function ConvertFrom-MtAnssiAdKrbtgtRow {
    <#
    .SYNOPSIS
    Gives the rows of the pack's search for krbtgt_ accounts the form of Maester's users.

    .DESCRIPTION
    Returns one object per row with DistinguishedName, SamAccountName, Enabled, Created and
    PasswordLastSet (UTC), as Get-MtAnssiAdRodcKrbtgt reads them. A value that was not read is
    $null; so is the date of a password that was never set. A row whose objectClass shows
    something other than a user, or a computer, is left out. A row whose objectClass was not read
    is kept: it could be a user.

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with objectClass, sAMAccountName, userAccountControl,
    whenCreated and pwdLastSet.

    .EXAMPLE
    ConvertFrom-MtAnssiAdKrbtgtRow -Row $rows

    Returns the users among the rows.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    foreach ($item in $Row) {
        $class = @($item.Attribute['objectClass'] | Where-Object { $_ })
        if ($class.Count -gt 0 -and ($class -notcontains 'user' -or $class -contains 'computer')) {
            continue
        }

        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        $created = [datetime]::MinValue
        $isDate = [datetime]::TryParseExact(
            ([string]@($item.Attribute['whenCreated'])[0] -replace '\..*$'), 'yyyyMMddHHmmss',
            $invariant, $styles, [ref]$created)
        $ticks = 0L
        $null = [long]::TryParse([string]@($item.Attribute['pwdLastSet'])[0], [ref]$ticks)
        [pscustomobject]@{
            DistinguishedName = [string]$item.DistinguishedName
            SamAccountName    = [string]@($item.Attribute['sAMAccountName'])[0]
            Enabled           = if ($null -ne $flags) { ($flags -band 2) -eq 0 }
            Created           = if ($isDate) { $created }
            PasswordLastSet   = if ($ticks -gt 0) { [datetime]::FromFileTimeUtc($ticks) }
        }
    }
}
