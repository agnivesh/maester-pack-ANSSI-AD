function Get-MtAnssiAdListContentsLimit {
    <#
    .SYNOPSIS
    Returns the sentence that states what no search of the domain can show.

    .DESCRIPTION
    In the default mode, an object is visible only to whoever has the List Contents right on its
    container. In List Object mode, the List Object right on both the object and the container
    makes it visible too (MS-ADTS 5.1.3.3.6). Whoever owns an organizational unit can deny these
    rights on it, and the search returns no sign of the objects in it. The checks that search the
    whole domain give this sentence with their result.

    .EXAMPLE
    Get-MtAnssiAdListContentsLimit

    Returns 'Objects in a container whose contents the identity may not list go unnoticed: ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return 'Objects in a container whose contents the identity may not list go unnoticed: ' +
    'whoever owns an organizational unit can deny that right on it.'
}
