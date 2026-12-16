function Read-MtAnssiAdResourceDelegation {
    <#
    .SYNOPSIS
    Reads the resource-based constrained delegations of the domain and keeps those on a
    privileged account.

    .DESCRIPTION
    Finds the domain controllers among the collected computers and the privileged accounts with
    Get-MtAnssiAdPrivilegedAccount, then reads with the pack's own search every object that has
    msDS-AllowedToActOnBehalfOfOtherIdentity, as the identity running Maester. Returns Reason,
    Account, TargetGap, ReadNote, ControllerCount and RowCount (the number of objects with the
    attribute). Reason is the sentence to skip with when the computers or the domain controller
    entries are missing or empty, no domain controller is found, or the read fails. Account holds
    the objects of Get-MtAnssiAdDcResourceDelegation. TargetGap says why other objects may be
    privileged too (Format-MtAnssiAdPrivilegedTargetGap); it is also put before ReadNote, which
    says how the pack read them and, in a child domain, starts with RootNote of Privileged.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain, Users, Computers, Groups and
    DomainControllers categories.

    .EXAMPLE
    $read = Read-MtAnssiAdResourceDelegation -State $adState

    Returns the privileged accounts that allow the delegation, or the reason to skip.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{
        Reason = $null; Account = @(); TargetGap = ''; ListObjectGap = ''; ReadNote = ''
        ControllerCount = 0; RowCount = 0
    }
    $categories = @('Computers', 'DomainControllers')
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name $categories
    if (-not $result.Reason) {
        $result.Reason = Get-MtAnssiAdEmptyDataReason -State $State -Name $categories
    }
    if ($result.Reason) { return $result }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers)
    $result.ControllerCount = $controllers.Count
    if ($controllers.Count -eq 0) {
        $result.Reason = 'No domain controller computer account was found in the collected data.'
        return $result
    }

    $attribute = 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter "($attribute=*)" -Attribute 'sAMAccountName' -BinaryAttribute $attribute)
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -Subject 'The resource-based delegations' `
            -ErrorRecord $_ -SafeIdentity $context.SafeIdentity
        return $result
    }

    $result.RowCount = $rows.Count
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $State
    $trusteeName = @{}
    $effectiveCount = 0
    $emptyNote = ''
    if ($rows.Count -gt 0) {
        $trusteeName = Get-MtAnssiAdTrusteeName `
            -Principal (@($State.Users) + @($State.Computers) + @($State.Groups))
        $result.Account = @(Get-MtAnssiAdDcResourceDelegation -Row $rows -Controller $controllers `
                -PrivilegedAccount $privileged.Account -TrusteeName $trusteeName)
        $effectiveCount = @($rows | Where-Object {
                $sd = Get-MtAnssiAdResourceDelegationPrincipal -Value $_.Attribute[$attribute]
                (-not $sd.Parsed) -or $sd.Unsettled -or ($sd.Principal.Count -gt 0)
            }).Count
        $emptyNote = $privileged.EmptyNote
    }
    $result.TargetGap = Format-MtAnssiAdPrivilegedTargetGap -Privileged $privileged `
        -DelegationCount $effectiveCount
    $note = Format-MtAnssiAdReadNote -Context $context `
        -Subject "The $($rows.Count) objects with $attribute"
    $result.ReadNote = "$emptyNote$(("$($result.TargetGap) $note").Trim())"
    # A reason why the accounts are not known names the root already.
    if (-not $result.TargetGap.Contains($privileged.RootNote)) {
        $result.ReadNote = "$($privileged.RootNote)$($result.ReadNote)"
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $result.ListObjectGap = $listObject.Gap
    $result.ReadNote = "$($result.ReadNote) $($privileged.SearchNote)".Trim()
    $extraNote = @($listObject.Note | Where-Object { $_ } |
            Where-Object { -not $result.ReadNote.Contains($_) }) -join ' '
    $result.ReadNote = "$($result.ReadNote) $extraNote".Trim()
    return $result
}
