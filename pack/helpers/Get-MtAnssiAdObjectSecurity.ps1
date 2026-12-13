function Get-MtAnssiAdObjectSecurity {
    <#
    .SYNOPSIS
    Reads the owner and DACL of objects named by their distinguished names.

    .DESCRIPTION
    Reads each object with one base search of Search-MtAnssiAdObjectSecurity (SD flags for owner,
    group and DACL), with the extra attributes asked, and returns the objects in the order of the
    names given. An object whose descriptor cannot be judged carries a Problem and Ace $null.
    So does an object that the search does not return, or whose search answers noSuchObject
    (Test-MtAnssiAdNoSuchObject): it is missing, or hidden from the identity that read. Its
    Attribute is $null and its Name is its distinguished name. The caller counts it as not
    assessed and still judges the others. Throws when a search fails for another reason.
    Nothing is cached: every call reads again.

    .PARAMETER ProtocolEvidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER DistinguishedName
    The objects to read.

    .PARAMETER Attribute
    Extra attributes to read as text, such as gPLink.

    .EXAMPLE
    Get-MtAnssiAdObjectSecurity -ProtocolEvidence $evidence -DistinguishedName $dn

    Returns the owner and DACL entries of each object.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $ProtocolEvidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [AllowEmptyCollection()]
        [string[]] $Attribute = @()
    )

    $objects = foreach ($name in $DistinguishedName) {
        $found = @()
        $problem = 'Not found by the identity that read.'
        try {
            $found = @(Search-MtAnssiAdObjectSecurity -Evidence $ProtocolEvidence `
                    -SearchBase $name -Scope Base -Attribute $Attribute)
        } catch {
            if (Test-MtAnssiAdInvalidName -ErrorRecord $_) {
                $problem = 'This is not a valid distinguished name.'
            } elseif (-not (Test-MtAnssiAdNoSuchObject -ErrorRecord $_)) { throw }
        }
        if ($found.Count -gt 0) {
            $found[0]
            continue
        }
        [pscustomobject]@{
            DistinguishedName = $name
            Name              = $name
            ObjectClass       = @()
            OwnerSid          = $null
            Ace               = $null
            Attribute         = $null
            Problem           = $problem
        }
    }
    return @($objects)
}
