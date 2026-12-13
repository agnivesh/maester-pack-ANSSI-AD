function Get-MtAnssiAdNextRangeStart {
    <#
    .SYNOPSIS
    Checks the range that a directory returned and says where the next one starts.

    .DESCRIPTION
    A domain controller names a part of a long attribute with the range it holds, for example
    member;range=0-1499, and the last part with an asterisk (MS-ADTS 3.1.1.3.1.3.3). Returns the
    index of the first value still to read, or 0 when this is the last part or the whole
    attribute. Returns $null when there is no name, or the range does not start where it was
    asked to, or ends before it starts: values would then be missing or read again.

    .PARAMETER Name
    The attribute name with its range, or without one, or empty.

    .PARAMETER Start
    The index that the range must start with.

    .EXAMPLE
    Get-MtAnssiAdNextRangeStart -Name 'member;range=0-1499' -Start 0

    Returns 1500.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Name,
        [Parameter(Mandatory)] [int] $Start
    )

    if (-not $Name) { return $null }
    if ($Name -notmatch ';range=(\d+)-(\d+|\*)$') { return 0 }
    $first, $last = $Matches[1], $Matches[2]
    if ([int]$first -ne $Start) { return $null }
    if ($last -eq '*') { return 0 }
    if ([int]$last -lt $Start) { return $null }
    return [int]$last + 1
}
