function ConvertTo-MtAnssiAdManagedAccount {
    <#
    .SYNOPSIS
    Converts a managed service account read over LDAP to the object the checks judge.

    .DESCRIPTION
    Returns DistinguishedName, Name (sAMAccountName, else the distinguished name), Type (gMSA, MSA,
    dMSA, or Unknown when the account returned no object class that names one), Enabled, which is
    $null when userAccountControl was not read as one number, PasswordRead, PasswordLastSet and
    LastLogonDate. PasswordRead is $false when pwdLastSet was not read; a value of 0 is read and
    gives no date, as for Maester's accounts whose password was never set.

    .PARAMETER Row
    An entry of Search-MtAnssiAdLdap, read with objectClass, sAMAccountName, userAccountControl,
    pwdLastSet and lastLogonTimestamp.

    .EXAMPLE
    ConvertTo-MtAnssiAdManagedAccount -Row $row

    Returns the account with its type, enabled state and dates.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Row
    )

    $attribute = $Row.Attribute
    $type = Get-MtAnssiAdMaesterManagedType `
        -Computer ([pscustomobject]@{ ObjectClass = @($attribute['objectClass']) }) `
        -DistinguishedName '' -Listed @{}
    if (-not $type) { $type = 'Unknown' }

    $flags = [int]0
    $enabled = $null
    $control = @($attribute['userAccountControl'])
    if ($control.Count -eq 1 -and [int]::TryParse([string]$control[0],
            [System.Globalization.NumberStyles]::Integer,
            [System.Globalization.CultureInfo]::InvariantCulture, [ref]$flags) -and $flags -ge 0) {
        $enabled = ($flags -band 2) -eq 0
    }

    $password = ConvertFrom-MtAnssiAdFileTime -Value $attribute['pwdLastSet']
    $logon = ConvertFrom-MtAnssiAdFileTime -Value $attribute['lastLogonTimestamp']
    $name = @($attribute['sAMAccountName'])
    return [pscustomobject]@{
        DistinguishedName = $Row.DistinguishedName
        Name              = if ($name.Count -eq 1 -and $name[0]) { [string]$name[0] } else {
            $Row.DistinguishedName }
        Type              = $type
        Enabled           = $enabled
        PasswordRead      = $password.Read
        PasswordLastSet   = $password.Date
        LastLogonDate     = $logon.Date
    }
}
