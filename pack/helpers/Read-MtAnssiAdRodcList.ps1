function Read-MtAnssiAdRodcList {
    <#
    .SYNOPSIS
    Returns the read-only domain controllers that Maester or the pack's own search found.

    .DESCRIPTION
    Maester can read with a credential the pack does not have, and the reverse, so neither
    collection alone shows every read-only domain controller (RODC). Runs
    Get-MtAnssiAdDomainController on the Computers and DomainControllers of the state and keeps
    the ReadOnly ones, then runs Search-MtAnssiAdRodc, as the identity running Maester, and adds
    the accounts that Maester did not return as an RODC, named by their distinguished name.

    Returns Reason, the sentence to skip with when one of the two collections is missing or empty,
    no domain controller account is found (a domain always has one), or the search fails; Rodc,
    each with DistinguishedName and Computer; Row, the rows of the search; and ReadNote, how the
    pack read them.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Attribute
    The attribute to read on each RODC, such as msDS-RevealedList.

    .EXAMPLE
    Read-MtAnssiAdRodcList -State $adState -Attribute 'msDS-RevealedList'

    Returns Reason, Rodc, Row and ReadNote.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Attribute
    )

    $result = [pscustomobject]@{ Reason = $null; Rodc = @(); Row = @(); ReadNote = '' }
    $categories = @('Computers', 'DomainControllers')
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name $categories
    if (-not $result.Reason) {
        $result.Reason = Get-MtAnssiAdEmptyDataReason -State $State -Name $categories
    }
    if ($result.Reason) { return $result }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers)
    if ($controllers.Count -eq 0) {
        $result.Reason = 'No domain controller computer account was found in the collected data.'
        return $result
    }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Row = @(Search-MtAnssiAdRodc -Evidence $State.ProtocolEvidence `
                -Attribute $Attribute)
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The read-only domain controllers' -SafeIdentity $context.SafeIdentity
        return $result
    }

    $known = @($controllers | Where-Object { $_.Type -eq 'ReadOnly' })
    $added = foreach ($row in $result.Row) {
        $dn = [string]$row.DistinguishedName
        if ($dn -notin $known.DistinguishedName) {
            [pscustomobject]@{ DistinguishedName = $dn; Computer = [pscustomobject]@{ Name = $dn } }
        }
    }
    $result.Rodc = $known + @($added)
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject "The read-only domain controllers ($($result.Rodc.Count))"
    return $result
}
