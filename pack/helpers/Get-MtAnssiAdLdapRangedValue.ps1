function Get-MtAnssiAdLdapRangedValue {
    <#
    .SYNOPSIS
    Reads the rest of a multi-valued attribute that the directory returned in ranges.

    .DESCRIPTION
    A domain controller returns at most a set number of values of an attribute such as member
    (1500 by default) and names the attribute with the range it holds, for example
    member;range=0-1499. The next values are read with a base search on the object that asks
    for member;range=1500-*, until a range ends with *. Returns the values from Start to the
    end, as text, or as byte arrays when ValueType is [byte[]], so that every range of a binary
    attribute keeps the type of the first one. Throws when a range cannot be read, so a caller
    never works on part of them.

    .PARAMETER Connection
    The bound connection from Open-MtAnssiAdLdapConnection.

    .PARAMETER DistinguishedName
    The object that holds the attribute.

    .PARAMETER Name
    The attribute name without its range, for example member.

    .PARAMETER Start
    The index of the first value still to read.

    .PARAMETER ValueType
    [string] (the default) to read the values as text, or [byte[]] to read them as bytes.

    .EXAMPLE
    Get-MtAnssiAdLdapRangedValue -Connection $connection -DistinguishedName $dn -Name member `
        -Start 1500

    Returns the members of the group from the 1501st on.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Connection,

        [Parameter(Mandatory)]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $Name,

        [Parameter(Mandatory)]
        [int] $Start,

        [ValidateScript({ $_ -eq [string] -or $_ -eq [byte[]] })]
        [type] $ValueType = [string]
    )

    $values = [System.Collections.Generic.List[object]]::new()
    $done = $false
    while (-not $done) {
        $scope = [System.DirectoryServices.Protocols.SearchScope]::Base
        $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
            -ArgumentList @($DistinguishedName, '(objectClass=*)', $scope,
            [string[]]@("$Name;range=$Start-*"))
        $response = Send-MtAnssiAdLdapRequest -Connection $Connection -Request $request
        $entry = @($response.Entries)[0]
        $ranged = @($entry.Attributes.AttributeNames | Where-Object { $_ -like "$Name;range=*" })
        $isRange = $ranged.Count -eq 1 -and $ranged[0] -match ';range=\d+-(\d+|\*)$'
        if ($null -eq $entry -or -not $isRange) {
            throw "The directory did not return the values of $Name from $Start on " +
                "$DistinguishedName."
        }
        foreach ($value in $entry.Attributes[$ranged[0]].GetValues($ValueType)) {
            $values.Add($value)
        }
        $done = $Matches[1] -eq '*'
        if (-not $done) { $Start = [int]$Matches[1] + 1 }
    }
    return $values.ToArray()
}
