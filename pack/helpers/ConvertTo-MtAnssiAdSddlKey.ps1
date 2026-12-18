function ConvertTo-MtAnssiAdSddlKey {
    <#
    .SYNOPSIS
    Writes the key of an ACE of an SDDL string: the same text for ACEs that mean the same.

    .DESCRIPTION
    Takes the six fields of an ACE (type, flags, rights, object type, inherited object type,
    trustee) and returns type|flags|rights|object type|inherited object type|trustee. The type is
    A, D, OA or OD, the flags are sorted, the rights become one number (two-letter codes of the
    SDDL, or a number written 0x...), GUIDs are in one form (the braces and the dashes do not
    matter) in lower case, and a trustee alias with a fixed SID becomes that SID in upper case.
    Aliases that depend on the domain stay as symbols.
    Throws for a type that is not one of the four, an unknown flag, right or alias, and a bad
    GUID or trustee.

    .PARAMETER Field
    The six fields of the ACE.

    .EXAMPLE
    ConvertTo-MtAnssiAdSddlKey -Field 'A', '', 'RP', '', '', 'BA'

    Returns 'A||16||||S-1-5-32-544'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string[]] $Field
    )

    $type = $Field[0].ToUpperInvariant()
    if ($type -notin 'A', 'D', 'OA', 'OD') { throw "The ACE type '$($Field[0])' is not known." }
    $flag = @([regex]::Matches($Field[1].ToUpperInvariant(), '..') | ForEach-Object Value)
    $unknown = @($flag | Where-Object { $_ -notin 'OI', 'CI', 'NP', 'IO', 'ID' })
    if ($unknown -or $Field[1].Length % 2) { throw "The ACE flags '$($Field[1])' are not known." }
    $guid = foreach ($text in $Field[3], $Field[4]) {
        $parsed = [guid]::Empty
        if ($text -and -not [guid]::TryParse($text, [ref]$parsed)) {
            throw "'$text' is not a GUID."
        }
        if ($text) { $parsed.ToString() } else { '' }
    }
    return ($type, (($flag | Sort-Object) -join ''), (Get-MtAnssiAdSddlRight -Right $Field[2]),
        $guid[0], $guid[1], (Get-MtAnssiAdSddlTrustee -Trustee $Field[5])) -join '|'
}
