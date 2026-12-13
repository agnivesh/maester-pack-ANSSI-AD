function Format-MtAnssiAdGpoLinkGap {
    <#
    .SYNOPSIS
    Writes the sentences that say which links of GPOs were not read.

    .DESCRIPTION
    One sentence each for a container that links a GPO by default but showed no link, for the
    containers that were not read, and for the links that were not read to their end. Names are
    escaped, at most three per sentence. Returns nothing when every link was read.

    .PARAMETER Read
    The result of Get-MtAnssiAdPrivilegedGpo.

    .EXAMPLE
    Format-MtAnssiAdGpoLinkGap -Read $read

    Returns the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Read
    )

    $sentence = [ordered]@{
        NoLink           = 'The directory returned no gPLink for {1}, which links a GPO by ' +
        'default: the attribute is probably not readable, so links of other containers may be ' +
        'missing too.'
        MissingContainer = '{0} containers of privileged accounts were not read, so the GPOs ' +
        'that apply to these accounts were not assessed: {1}.'
        UnreadLink       = 'The gPLink of {0} containers or sites was not read to its end, so ' +
        'more GPOs may apply: {1}.'
    }
    foreach ($name in $sentence.Keys) {
        $dn = @($Read.$name)
        if ($dn.Count -eq 0) { continue }
        $shown = @($dn | Select-Object -First 3 | ForEach-Object { Get-MtSafeMarkdown $_ })
        $sentence[$name] -f $dn.Count, ($shown -join '; ')
    }
}
