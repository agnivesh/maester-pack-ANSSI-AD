function Get-MtAnssiAdKeyCredentialLimit {
    <#
    .SYNOPSIS
    Writes the sentences that state what the key credential check cannot show.

    .DESCRIPTION
    Domain-joined devices register a key for their own computer account, so a domain controller
    may hold one. An administrator group in the token of the reader makes it likely that the
    reader can read the attribute, but does not prove it: an explicit deny on the attribute for
    such a group would remove objects from the search, and the descriptors of the objects are not
    read. When values are only listed, a sentence says how many, and that the result is then a
    note about them and not a verdict.

    .PARAMETER Listed
    The number of values that are only listed.

    .PARAMETER Total
    The number of values of the accounts and domain controllers that were looked at.

    .EXAMPLE
    Get-MtAnssiAdKeyCredentialLimit -Listed 2 -Total 3
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [int] $Listed,
        [Parameter(Mandatory)] [int] $Total
    )

    $limit = 'Domain-joined devices running Windows 10 or Windows Server 2016 and later ' +
        'register a key for their own computer account, so a domain controller may hold one. ' +
        'An administrator group in the token of the reader makes it likely that the reader ' +
        'can read the attribute, but does not prove it: an explicit deny on the attribute for ' +
        'such a group would remove objects from the search, and the descriptors of the ' +
        'objects are not read.'
    if ($Listed -gt 0) {
        $limit += " $Listed of $Total key credential(s) are only listed: for them the " +
            'directory holds nothing that separates a legitimate key from a planted one, so ' +
            'the result is a note about them and not a verdict.'
    }
    return $limit
}
