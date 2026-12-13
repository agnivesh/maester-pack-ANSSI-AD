function Select-MtAnssiAdLdapRange {
    <#
    .SYNOPSIS
    Finds the one ranged attribute of an entry that holds values, for range retrieval.

    .DESCRIPTION
    A domain controller answers a range request with the attribute name and a range option, such
    as member;range=1500-2999 ([MS-ADTS] 3.1.1.3.1.3.3). A response may also name the attribute
    with another range that holds no value. Names of that attribute with a range option and no
    value are ignored. Returns the name of the only ranged attribute that holds values, or $null
    when there is none, more than one, or the entry is missing, so that the caller never reads
    part of the values.

    .PARAMETER Entry
    The SearchResultEntry of the object, or $null when the response held no entry.

    .PARAMETER Name
    The attribute name without its range, for example member.

    .EXAMPLE
    Select-MtAnssiAdLdapRange -Entry $entry -Name member

    Returns 'member;range=1500-2999', for example.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Entry,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($null -eq $Entry) { return $null }
    $populated = [System.Collections.Generic.List[string]]::new()
    foreach ($attributeName in $Entry.Attributes.AttributeNames) {
        $text = [string]$attributeName
        $isRange = $text -like "$Name;range=*" -and $text -match ';range=\d+-(\d+|\*)$'
        if ($isRange -and @($Entry.Attributes[$text].GetValues([string])).Count -gt 0) {
            $populated.Add($text)
        }
    }
    if ($populated.Count -ne 1) { return $null }
    return $populated[0]
}
