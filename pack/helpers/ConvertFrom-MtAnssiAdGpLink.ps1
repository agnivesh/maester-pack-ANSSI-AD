function ConvertFrom-MtAnssiAdGpLink {
    <#
    .SYNOPSIS
    Splits a gPLink value into its group policy links.

    .DESCRIPTION
     A gPLink value is a sequence of [LDAP://<GPO distinguished name>;<options>] entries.
    Returns Link, one object per entry with the GPO distinguished name and the Disabled (option
    bit 0x1) and Enforced (option bit 0x2) flags (Microsoft Learn, Group Policy scope), and
    Unparsed, the text that is not a link entry, without the spaces around it: empty when
    everything was read. A caller counts the container as not assessed otherwise. A name may
    hold ';' and ']': an entry ends at the first ';', digits and ']' in a row. Spaces after a
    comma that separates two components are removed, as the directory writes names without them.
    An option number of any length is read.

    .PARAMETER Value
    The gPLink value.

    .EXAMPLE
    ConvertFrom-MtAnssiAdGpLink -Value '[LDAP://cn={1},cn=policies,cn=system,DC=x;2]'

    Returns the link to cn={1},cn=policies,cn=system,DC=x, enforced and enabled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Value
    )

    $pattern = '\[LDAP://((?:(?!\[LDAP://).)+?);(\d+)\]'
    $link = foreach ($match in [regex]::Matches([string]$Value, $pattern, 'IgnoreCase')) {
        # The options are a decimal number of any length. Its two lowest bits depend only on
        # the last two digits, because 100 is divisible by 4.
        $digits = $match.Groups[2].Value
        $options = [int]$digits.Substring([Math]::Max(0, $digits.Length - 2))
        [PSCustomObject]@{
            Gpo      = $match.Groups[1].Value -replace '(?<=[^\\](?:\\\\)*,)\s+', ''
            Disabled = [bool]($options -band 1)
            Enforced = [bool]($options -band 2)
        }
    }
    return [PSCustomObject]@{
        Link     = @($link)
        Unparsed = [regex]::Replace([string]$Value, $pattern, '', 'IgnoreCase').Trim()
    }
}
