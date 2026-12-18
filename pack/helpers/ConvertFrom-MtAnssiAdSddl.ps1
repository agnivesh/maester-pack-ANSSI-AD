function ConvertFrom-MtAnssiAdSddl {
    <#
    .SYNOPSIS
    Reads the DACL of a security descriptor in SDDL, so that two descriptors can be compared.

    .DESCRIPTION
    Takes the string form of a security descriptor, such as the defaultSecurityDescriptor of a
    class. Only the DACL is read: the owner, group and SACL parts are left out. Returns Flag (the
    protection flags of the DACL, AI, AR and P, in that fixed order) and Entry, one object for
    each ACE with Text (the ACE as written) and Key. The Key is the same for two ACEs that mean
    the same: the rights are one number, so their order does not matter, the entry flags are
    sorted, GUIDs and trustees are compared without regard to case, and a trustee alias that
    stands for a fixed SID (BA for S-1-5-32-544) is replaced by the SID. The aliases that depend
    on the domain (DA, EA, CA and others) stay as they are.

    Throws, with the reason, for what it cannot read, so that a caller never compares a part of
    a descriptor: see Get-MtAnssiAdSddlAce and ConvertTo-MtAnssiAdSddlKey.

    .PARAMETER Sddl
    The security descriptor as a string.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSddl -Sddl 'D:P(A;;GA;;;SY)'

    Returns the flag P and one entry.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Sddl
    )

    $dacl = Get-MtAnssiAdSddlAce -Sddl $Sddl
    $entry = foreach ($ace in $dacl.Ace) {
        [pscustomobject]@{
            Text = $ace.Text
            Key  = ConvertTo-MtAnssiAdSddlKey -Field $ace.Field
        }
    }
    $flag = @('AI', 'AR', 'P').Where({ $dacl.Head.Contains($_) })
    return [pscustomobject]@{ Flag = [string[]]$flag; Entry = @($entry) }
}
