function Read-MtAnssiAdCriticalObject {
    <#
    .SYNOPSIS
    Reads the owner and DACL of the objects ANSSI needs, and says which cannot be read.

    .DESCRIPTION
    Lists the targets of the domain (Get-MtAnssiAdCriticalObjectScope) and reads each one with
    Search-MtAnssiAdObjectSecurity, as the identity running Maester. Returns Row, Note and Reason.

    Row holds one object per target with Object, DistinguishedName and Problem: 'Not found by
    the identity that read' when the search returned nothing or answered noSuchObject (the
    object, or the container searched, is missing or hidden from that identity:
    Search-MtAnssiAdCriticalTarget), the reason the security descriptor cannot be judged, or
    $null when the owner and DACL were read. Note says how and as whom the objects were read,
    after the note that Schema Admins and Enterprise Admins were not checked outside the forest
    root domain.

    Reason is set, and Row $null, when the domain, its SID or the RootDSE was not read, or a
    search failed for another reason (connection, bind): the error then names the identity.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $read = Read-MtAnssiAdCriticalObject -State $adState

    Returns the critical objects in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Row = $null; Note = $null; Reason = $null }
    $scope = Get-MtAnssiAdCriticalObjectScope -State $State
    $result.Reason = $scope.Reason
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = foreach ($item in $scope.Target) {
            $found = @(Search-MtAnssiAdCriticalTarget -Evidence $State.ProtocolEvidence `
                    -Target $item)
            [pscustomobject]@{
                Object            = $item.Object
                DistinguishedName = @($found.DistinguishedName)[0]
                Problem           = if ($found.Count -eq 0) {
                    'Not found by the identity that read'
                } else { $found[0].Problem }
            }
        }
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject 'The critical objects' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    $result.Row = @($rows)
    $result.Note = $scope.Note + (Format-MtAnssiAdReadNote -Context $context `
            -Subject "The critical objects ($($scope.Target.Count))")
    return $result
}
