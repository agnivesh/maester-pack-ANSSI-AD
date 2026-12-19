function Read-MtAnssiAdDomainObjectAce {
    <#
    .SYNOPSIS
    Reads the permissions of the domain object, or says why not.

    .DESCRIPTION
    Reads the object that the RootDSE names as the domain (Read-MtAnssiAdPermission). Returns
    DistinguishedName, Ace (the entries of its DACL), Note (how and as whom it was read) and
    Reason, the sentence to skip with when the connection details, the RootDSE, the object or
    its permissions are missing, or the search failed.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdDomainObjectAce -State $adState

    Returns the entries in Ace, or the reason to skip in Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{
        DistinguishedName = [string]$State.RootDSE.DefaultNamingContext
        Ace = @(); Note = ''; Reason = $null
    }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State `
        -Name 'ProtocolEvidence', 'RootDSE'
    if (-not $result.Reason -and -not $result.DistinguishedName) {
        $result.Reason = 'The RootDSE does not name the domain to read the permissions from.'
    }
    if ($result.Reason) { return $result }

    $read = Read-MtAnssiAdPermission -State $State -DistinguishedName $result.DistinguishedName `
        -Subject 'The permissions of the domain object'
    $result.Note = $read.Note
    $result.Reason = $read.Reason
    if ($result.Reason) { return $result }
    if ($null -eq $read.Object[0].Ace) {
        $result.Reason = 'The permissions of the domain object were not assessed: ' +
        "$(Get-MtSafeMarkdown ([string]$read.Object[0].Problem)) $($read.Note)"
        return $result
    }
    $result.Ace = @($read.Object[0].Ace)
    return $result
}
