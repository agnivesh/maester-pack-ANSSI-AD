function Read-MtAnssiAdRodcList {
    <#
    .SYNOPSIS
    Returns the read-only domain controllers that Maester or the pack's own search found.

    .DESCRIPTION
    Maester can read with a credential the pack does not have, and the reverse, so neither
    collection alone shows every read-only domain controller (RODC). Runs
    Get-MtAnssiAdDomainController on the Computers and DomainControllers of the state and keeps
    the ReadOnly ones, then runs Search-MtAnssiAdRodc, as the identity running Maester, and adds
    the RODCs that Maester did not return (Select-MtAnssiAdUncollectedRodc).

    Returns Reason, the sentence to skip with when one of the two collections is missing or empty,
    no domain controller account is found (a domain always has one), or the search fails; Rodc,
    each with DistinguishedName and Computer; Row, the rows of the search; ReadNote, how many
    accounts the search returned and as whom the pack read them; Unseen, the domain
    controllers that may be read-only but whose account does not tell (Get-MtAnssiAdUnseenRodc),
    and the domain controller entries that name no account, in the form of Rodc; and SourceNote,
    the sentences that name these and the RODCs one of the sources missed, empty when there is
    none.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Attribute
    The attribute to read on each RODC, such as msDS-RevealedList.

    .EXAMPLE
    Read-MtAnssiAdRodcList -State $adState -Attribute 'msDS-RevealedList'

    Returns Reason, Rodc, Row, ReadNote, Unseen and SourceNote.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Attribute
    )

    $result = [pscustomobject]@{
        Reason = $null; Rodc = @(); Row = @(); ReadNote = ''; Unseen = @(); SourceNote = ''
    }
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
                -Attribute 'sAMAccountName', 'userAccountControl', 'primaryGroupID', $Attribute)
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The read-only domain controllers' -SafeIdentity $context.SafeIdentity
        return $result
    }

    $known = @($controllers | Where-Object { $_.Type -eq 'ReadOnly' })
    $added = @(Select-MtAnssiAdUncollectedRodc -Row $result.Row -Known $known.DistinguishedName)
    $result.Rodc = $known + $added
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject ("The $($result.Row.Count) accounts that the search for read-only domain " +
            'controllers returned')

    $rowDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($result.Row | ForEach-Object { $_.DistinguishedName }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $missed = @($known | Where-Object { -not $rowDn.Contains([string]$_.DistinguishedName) })
    $result.SourceNote = Format-MtAnssiAdSourceGap -Kind 'read-only domain controllers' `
        -OnlyPack @($added | ForEach-Object { $_.Computer.Name }) `
        -OnlyMaester @($missed | ForEach-Object { $_.Computer.Name })
    $result.Unseen = @(Get-MtAnssiAdUnseenRodc -State $State `
            -Known (@($known | ForEach-Object { $_.DistinguishedName }) + @($rowDn)))
    if ($result.Unseen.Count -gt 0) {
        $names = @($result.Unseen | Select-Object -First 10 |
                ForEach-Object { Get-MtSafeMarkdown $_.DistinguishedName })
        $result.SourceNote = ("$($result.SourceNote) The sites show " +
            "$($result.Unseen.Count) domain controllers whose account was not returned, or " +
            "only without its flags, and that may be read-only: $($names -join '; ').").Trim()
    }
    $gap = Format-MtAnssiAdControllerGap -DomainController $State.DomainControllers
    $result.SourceNote = "$($result.SourceNote) $gap".Trim()
    $result.Unseen += @(Select-MtAnssiAdUnlinkedController `
            -DomainController $State.DomainControllers)
    return $result
}
