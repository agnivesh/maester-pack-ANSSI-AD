function ConvertFrom-MtAnssiAdLdapEntry {
    <#
    .SYNOPSIS
    Turns one LDAP search entry into a table of its attribute values.

    .DESCRIPTION
    Returns a hashtable, whose keys ignore case, from each attribute name to the array of its
    values. An attribute listed in BinaryAttribute keeps its values as byte arrays; any other
    attribute gives text. An attribute that the directory returned in ranges, such as
    member;range=0-1499, is read to its end with Get-MtAnssiAdLdapRangedValue and stored under
    its plain name. An attribute that the directory did not return has no key.

    When a value list is too long, the directory returns the attribute twice: once under its
    plain name with no values, and once with a range option and the values ([MS-ADTS]
    3.1.1.3.1.3.3), in no set order. The ranged one always wins, so the result does not depend
    on the order of the two. A range asked by name can come with an empty range next to the
    populated one; a range without values is ignored, and gives no key when it is the only one.

    .PARAMETER Entry
    A System.DirectoryServices.Protocols.SearchResultEntry.

    .PARAMETER BinaryAttribute
    The names of the attributes to return as bytes, such as objectSid.

    .PARAMETER Connection
    The bound connection, used to read the rest of a ranged attribute.

    .EXAMPLE
    ConvertFrom-MtAnssiAdLdapEntry -Entry $entry -BinaryAttribute objectSid -Connection $connection

    Returns @{ sAMAccountName = @('alice'); objectSid = @(<bytes>) } for a user entry.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [object] $Entry,

        [AllowEmptyCollection()]
        [string[]] $BinaryAttribute = @(),

        [Parameter(Mandatory)]
        [object] $Connection
    )

    $values = @{}
    foreach ($attributeName in $Entry.Attributes.AttributeNames) {
        $name = ([string]$attributeName -split ';')[0]
        $isRanged = [string]$attributeName -match ';range=\d+-(\d+|\*)$'
        if (-not $isRanged -and $values.ContainsKey($name)) { continue }
        $type = if ($BinaryAttribute -contains $name) { [byte[]] } else { [string] }
        $read = @($Entry.Attributes[[string]$attributeName].GetValues($type))
        if ($isRanged -and $read.Count -eq 0) { continue }
        if ([string]$attributeName -match ';range=\d+-(\d+)$') {
            $next = [int]$Matches[1] + 1
            $read += @(Get-MtAnssiAdLdapRangedValue -Connection $Connection `
                    -DistinguishedName $Entry.DistinguishedName -Name $name -Start $next `
                    -ValueType $type)
        }
        $values[$name] = $read
    }
    return $values
}
