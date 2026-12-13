function Read-MtAnssiAdPermission {
    <#
    .SYNOPSIS
    Reads the owner and DACL of objects for a check of permissions, or says why not.

    .DESCRIPTION
    Reads the objects named (Get-MtAnssiAdObjectSecurity), or every object of a search
    (Search-MtAnssiAdObjectSecurity) with the filter (objectClass=*), so that an object that
    hides its class is returned too (MS-ADTS 3.1.1.3.1.3.1). Returns Object, Reason, Note
    and Gap. After a search, Gap is a sentence when objects can hide from it
    (Get-MtAnssiAdListObjectGap): the check must give it to its verdict.

    An object that is not found, and the base of a search that is missing or hidden, is
    returned with a Problem and without Ace: the check counts it as not assessed. Reason is the
    sentence to skip with when the read failed otherwise; it names the identity. Note says how
    and as whom the objects were read.

    .PARAMETER State
    The state returned by Get-MtADDomainState, for a search with the Configuration category.

    .PARAMETER Subject
    What is read, as the start of a sentence, such as 'The permissions of the schema objects'.

    .PARAMETER DistinguishedName
    The objects to read.

    .PARAMETER SearchBase
    The base of the search, instead of DistinguishedName.

    .PARAMETER Scope
    The scope of the search: OneLevel or Subtree (the default).

    .PARAMETER Attribute
    Extra attributes to read as text.

    .EXAMPLE
    Read-MtAnssiAdPermission -State $adState -Subject 'The permissions' -DistinguishedName $dn

    Returns the objects in Object, or the reason to skip in Reason.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Name')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory, ParameterSetName = 'Search')]
        [string] $SearchBase,

        [Parameter(ParameterSetName = 'Search')]
        [ValidateSet('OneLevel', 'Subtree')]
        [string] $Scope = 'Subtree',

        [AllowEmptyCollection()]
        [string[]] $Attribute = @()
    )

    $context = Get-MtAnssiAdReadContext -State $State
    $result = [pscustomobject]@{
        Object = @(); Reason = $null; Gap = ''
        Note   = Format-MtAnssiAdReadNote -Subject $Subject -Context $context
    }
    if ($PSCmdlet.ParameterSetName -eq 'Search') {
        $listObject = Get-MtAnssiAdListObjectGap -State $State
        $result.Gap = $listObject.Gap
        $result.Note = "$($result.Note) $($listObject.Note)".Trim()
    }
    try {
        if ($PSCmdlet.ParameterSetName -eq 'Name') {
            $result.Object = @(Get-MtAnssiAdObjectSecurity -DistinguishedName $DistinguishedName `
                    -Attribute $Attribute -ProtocolEvidence $State.ProtocolEvidence)
        } else {
            $result.Object = @(Search-MtAnssiAdObjectSecurity -SearchBase $SearchBase `
                    -Scope $Scope -Attribute $Attribute -Evidence $State.ProtocolEvidence)
        }
    } catch {
        if (Test-MtAnssiAdNoSuchObject -ErrorRecord $_) {
            # The base of the search stands for what could not be searched.
            $result.Object = @([pscustomobject]@{
                    DistinguishedName = $SearchBase; Name = $SearchBase; ObjectClass = @()
                    OwnerSid = $null; Ace = $null; Attribute = $null
                    Problem = 'Not found by the identity that read.'
                })
            return $result
        }
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $Subject -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
    }
    return $result
}
