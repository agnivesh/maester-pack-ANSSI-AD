function ConvertFrom-MtAnssiAdSecurityRow {
    <#
    .SYNOPSIS
    Reads the owner and the DACL entries of an object that the pack's search returned.

    .DESCRIPTION
    Takes one row of Search-MtAnssiAdLdap read with the SD flags control and nTSecurityDescriptor
    as a binary attribute, and returns DistinguishedName, Name, ObjectClass, OwnerSid, Ace (the
    DACL entries of Get-MtAnssiAdSecurityDescriptorAce), Attribute (the row's values) and Problem.

    An object whose descriptor cannot be judged is never taken for one without a dangerous
    entry: Ace stays $null and Problem says why, when the server returned no descriptor (the
    identity may lack the right to read it) or the descriptor does not parse cleanly (an offset
    or a size outside the bytes, no DACL, an entry that cannot be read); OwnerSid is then $null
    too. The error is kept on one line. An empty DACL gives an empty Ace list, not $null.

    An owner that was not returned (owner offset 0) leaves the object not assessed too: Ace
    $null and a Problem, since an owner can always rewrite the DACL. With OwnerOnly, the DACL is
    not read (the search asked for the owner alone). In full mode, an object whose objectClass
    was not returned is not assessed either. One of a class the pack does not know keeps its Ace
    and has a Problem when an entry cannot be judged (Get-MtAnssiAdClassProblem): it is partly
    assessed. A caller therefore judges the objects whose Ace is not $null, and counts those with
    a Problem as not assessed; an object can be in both.

    .PARAMETER Row
    One object returned by Search-MtAnssiAdLdap.

    .PARAMETER OwnerOnly
    Read the owner alone.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSecurityRow -Row $row

    Returns the owner and the DACL entries of the object, or the reason they cannot be judged.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Row,

        [switch] $OwnerOnly
    )

    $result = [pscustomobject]@{
        DistinguishedName = [string]$Row.DistinguishedName
        Name              = [string]@($Row.Attribute['name'])[0]
        ObjectClass       = [string[]]@($Row.Attribute['objectClass'] | Where-Object { $_ })
        OwnerSid          = $null
        Ace               = $null
        Attribute         = $Row.Attribute
        Problem           = $null
    }
    if (-not $result.Name) {
        $result.Name = Get-MtAnssiAdRdnValue -DistinguishedName $result.DistinguishedName
    }
    $descriptor = @($Row.Attribute['nTSecurityDescriptor'])[0]
    if ($null -eq $descriptor) {
        $result.Problem = 'The security descriptor was not returned: the identity may lack the ' +
        'right to read it.'
        return $result
    }

    try {
        $result.OwnerSid = Get-MtAnssiAdSecurityDescriptorOwnerSid -Descriptor $descriptor
        if (-not $OwnerOnly) {
            $result.Ace = @(Get-MtAnssiAdSecurityDescriptorAce -Descriptor $descriptor)
        }
    } catch {
        $result.OwnerSid = $null
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        $result.Problem = "The security descriptor cannot be read: $message"
        return $result
    }
    if (-not $result.OwnerSid) {
        $result.Ace = $null
        $result.Problem = 'The security descriptor names no owner.'
    } elseif (-not $OwnerOnly) {
        $result.Problem = Get-MtAnssiAdClassProblem -ObjectClass $result.ObjectClass `
            -Ace $result.Ace
        if ($result.ObjectClass.Count -eq 0) { $result.Ace = $null }
    }
    return $result
}
