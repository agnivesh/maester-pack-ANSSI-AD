function Read-MtAnssiAdRodcKrbtgt {
    <#
    .SYNOPSIS
    Returns the RODC krbtgt accounts that Maester or the pack's own search found.

    .DESCRIPTION
    Maester can read with a credential the pack does not have, and the reverse, so neither shows
    every krbtgt_ account alone. Runs one search, as the identity running Maester, for the
    msDS-KrbTgtLink values and for the accounts whose name starts with krbtgt_. The filter names
    no class: an account whose objectClass the identity cannot read would not match one. Adds
    the accounts that Maester did not return to those it did, by distinguished name without
    regard to case, and judges both with Get-MtAnssiAdRodcKrbtgt: only the link of an RODC
    counts.

    Returns Reason, the sentence to skip with when the search fails; Account, the accounts with
    IsOrphan, IsLinkUnread and Holder; Unread, the number of users that Maester returned without
    an account name and that the search did not return as a krbtgt_ account; ReadNote, what the
    pack read and as whom; and SourceNote, the sentences that name the accounts one source
    missed, empty when there is none.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Users category.

    .EXAMPLE
    Read-MtAnssiAdRodcKrbtgt -State $adState

    Returns Reason, Account, Unread, ReadNote and SourceNote.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $result = [pscustomobject]@{
        Reason = $null; Account = @(); Unread = 0; ReadNote = ''; SourceNote = ''
    }
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter '(|(msDS-KrbTgtLink=*)(sAMAccountName=krbtgt_*))' `
                -Attribute 'msDS-KrbTgtLink', 'objectClass', 'sAMAccountName',
                'userAccountControl', 'whenCreated', 'pwdLastSet')
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The krbtgt_ accounts and their links' -SafeIdentity $context.SafeIdentity
        return $result
    }

    $links = Get-MtAnssiAdKrbtgtLink -Row $rows
    $maester = @(Get-MtAnssiAdRodcKrbtgt -User $State.Users -Link $links)
    $pack = @(Get-MtAnssiAdRodcKrbtgt -User @(ConvertFrom-MtAnssiAdKrbtgtRow -Row $rows) `
            -Link $links)
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $maesterDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($maester | ForEach-Object { $_.DistinguishedName }), $ignoreCase)
    $packDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($pack | ForEach-Object { $_.DistinguishedName }), $ignoreCase)
    $added = @($pack | Where-Object { -not $maesterDn.Contains($_.DistinguishedName) })
    $missed = @($maester | Where-Object { -not $packDn.Contains([string]$_.DistinguishedName) })

    $result.Account = $maester + $added
    $result.Unread = @($State.Users | Where-Object {
            [string]::IsNullOrEmpty([string]$_.SamAccountName) -and
            -not $packDn.Contains([string]$_.DistinguishedName) }).Count
    $result.SourceNote = Format-MtAnssiAdSourceGap -Kind 'krbtgt_ accounts' `
        -OnlyPack @($added | ForEach-Object { $_.Name }) `
        -OnlyMaester @($missed | ForEach-Object { $_.Name })
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The msDS-KrbTgtLink values and the krbtgt_ accounts'
    return $result
}
