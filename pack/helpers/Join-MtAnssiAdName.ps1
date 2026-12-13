function Join-MtAnssiAdName {
    <#
    .SYNOPSIS
    Joins up to three names for a sentence and says when there are others.

    .DESCRIPTION
    Names are separated by a semicolon, since a distinguished name holds commas, and end with a
    full stop. They are not escaped.

    .PARAMETER Name
    The names.

    .EXAMPLE
    Join-MtAnssiAdName -Name 'a', 'b', 'c', 'd'

    Returns 'a; b; c; and others.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string[]] $Name
    )

    $more = if ($Name.Count -gt 3) { '; and others' } else { '' }
    return "$(@($Name | Select-Object -First 3) -join '; ')$more."
}
