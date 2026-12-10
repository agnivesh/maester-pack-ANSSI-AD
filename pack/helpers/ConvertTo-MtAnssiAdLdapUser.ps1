function ConvertTo-MtAnssiAdLdapUser {
    <#
    .SYNOPSIS
    Converts the attribute values of one user account read over LDAP to a row with typed values.

    .DESCRIPTION
    Returns DistinguishedName, Name (sAMAccountName), UserAccountControl and PrimaryGroupId. The
    two numbers are integers. A value that was not returned, is empty, is not a whole 32-bit
    number, or has several values where the attribute holds one, is $null, never 0: the caller
    must count the account as not assessed rather than read a value the directory did not give.

    Attribute names are matched whatever their case.

    .PARAMETER DistinguishedName
    The distinguished name of the entry.

    .PARAMETER Attribute
    A dictionary of attribute name to the values returned, as text.

    .EXAMPLE
    ConvertTo-MtAnssiAdLdapUser -DistinguishedName $dn -Attribute @{ primaryGroupID = @('513') }

    Returns a row whose PrimaryGroupId is 513 and whose UserAccountControl and Name are $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $DistinguishedName,

        [AllowNull()]
        [System.Collections.IDictionary] $Attribute
    )

    # A PowerShell hashtable matches its keys whatever their case.
    $single = @{}
    if ($null -ne $Attribute) {
        foreach ($key in $Attribute.Keys) {
            $values = @($Attribute[$key])
            $single[[string]$key] = if ($values.Count -eq 1) { [string]$values[0] } else { $null }
        }
    }

    $number = @{}
    foreach ($name in 'userAccountControl', 'primaryGroupID') {
        $parsed = 0
        $isNumber = [int]::TryParse([string]$single[$name],
            [System.Globalization.NumberStyles]::Integer,
            [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)
        $number[$name] = if ($isNumber) { $parsed } else { $null }
    }

    return [pscustomobject]@{
        DistinguishedName  = $DistinguishedName
        Name               = $single['sAMAccountName']
        UserAccountControl = $number['userAccountControl']
        PrimaryGroupId     = $number['primaryGroupID']
    }
}
