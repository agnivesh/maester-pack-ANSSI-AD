function Get-MtAnssiAdSddlAce {
    <#
    .SYNOPSIS
    Cuts the DACL of a security descriptor in SDDL into its flags and its ACEs.

    .DESCRIPTION
    Finds the DACL part (D:), which follows the owner (O:) and the group (G:) and comes before the
    SACL (S:), and returns Head (the text before the first ACE, the protection flags in upper
    case) and Ace,
    one object for each ACE with Text (the ACE with its parentheses) and Field (its six fields:
    type, flags, rights, object type, inherited object type and trustee). Throws when there is
    no DACL, when the head holds anything but the flags P, AI and AR, when an ACE is not closed,
    and when an ACE does not have six fields.

    .PARAMETER Sddl
    The security descriptor as a string.

    .EXAMPLE
    Get-MtAnssiAdSddlAce -Sddl 'D:P(A;;GA;;;SY)'

    Returns the head P and one ACE.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Sddl
    )

    $start = [regex]::Matches($Sddl, 'D:') | Where-Object {
        $Sddl.Substring(0, $_.Index) -match '^$|[OG]:(S-1-[0-9-]+|[A-Z]{2})$|\)$'
    } | Select-Object -First 1
    if (-not $start) { throw 'The security descriptor holds no DACL (D:).' }
    $dacl = ($Sddl.Substring($start.Index + 2) -split '(?<=^(?:P|AI|AR)*|\))S:', 2)[0]
    $head = ($dacl -split '\(', 2)[0].ToUpperInvariant()
    if ($head -notmatch '^(?:P|AI|AR)*$') { throw "The DACL flags '$head' are not known." }
    $rest = $dacl.Substring($head.Length)
    if ($rest -notmatch '^(\([^()]*\))*$') {
        throw 'The DACL holds an ACE that is not closed or is not in parentheses.'
    }
    $ace = foreach ($match in [regex]::Matches($rest, '\(([^()]*)\)')) {
        $field = $match.Groups[1].Value -split ';'
        if ($field.Count -ne 6) {
            throw "The ACE $($match.Value) does not have six fields, but $($field.Count)."
        }
        [pscustomobject]@{ Text = $match.Value; Field = [string[]]$field }
    }
    return [pscustomobject]@{ Head = $head; Ace = @($ace) }
}
