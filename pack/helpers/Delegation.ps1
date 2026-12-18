function Get-MtAnssiAdDelegationTargetType {
    <#
    .SYNOPSIS
    Builds a lookup from the distinguished name of each privileged account to what it is.

    .DESCRIPTION
    Returns a hashtable, whose keys ignore case as the directory does, from distinguished name to
    'Writable domain controller', 'Read-only domain controller' or, for another privileged
    account, its kind and the privileged groups that reach it. A domain controller is named as
    such even when it is also a privileged account through Domain Controllers.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER PrivilegedAccount
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdDelegationTargetType -Controller $controllers -PrivilegedAccount $accounts

    Returns the lookup.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $PrivilegedAccount
    )

    $typeByDn = @{}
    foreach ($item in $PrivilegedAccount) {
        $typeByDn[[string]$item.DistinguishedName] =
        "$($item.Kind) privileged through $($item.Group -join ', ')"
    }
    foreach ($item in $Controller) {
        $typeByDn[[string]$item.DistinguishedName] = if ($item.Type -eq 'ReadOnly') {
            'Read-only domain controller'
        } else { 'Writable domain controller' }
    }
    return $typeByDn
}

function Get-MtAnssiAdResourceDelegationPrincipal {
    <#
    .SYNOPSIS
    Parses msDS-AllowedToActOnBehalfOfOtherIdentity bytes and resolves allowed principals.

    .DESCRIPTION
    Decodes the binary security descriptor with Get-MtAnssiAdSecurityDescriptorAce, extracts
    effective allowed trustee SIDs with Get-MtAnssiAdDelegationAllowedSid, and maps each SID
    through the TrusteeName lookup (falling back to the raw SID string). Returns Parsed = $false
    when the descriptor bytes are missing or cannot be parsed, and Unsettled = $true when an
    earlier Deny entry may cancel an Allow entry through a group the trustee belongs to, which
    the ordered check cannot settle (Get-MtAnssiAdDelegationAllowedSid).

    .PARAMETER Value
    The raw attribute value collection from msDS-AllowedToActOnBehalfOfOtherIdentity.

    .PARAMETER TrusteeName
    A hashtable from SID to display name, as returned by Get-MtAnssiAdTrusteeName.

    .EXAMPLE
    Get-MtAnssiAdResourceDelegationPrincipal -Value $bytes -TrusteeName $names

    Returns an object with Parsed, Principal and Unsettled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [object] $Value,

        [hashtable] $TrusteeName = @{}
    )

    $bytes = $Value
    if ($Value -isnot [byte[]]) { $bytes = @($Value)[0] }
    if ($bytes -isnot [byte[]] -or $bytes.Length -eq 0) {
        return [pscustomobject]@{ Parsed = $false; Principal = @(); Unsettled = $false }
    }
    try {
        $aces = @(Get-MtAnssiAdSecurityDescriptorAce -Descriptor $bytes)
    } catch {
        return [pscustomobject]@{ Parsed = $false; Principal = @(); Unsettled = $false }
    }

    $allowed = Get-MtAnssiAdDelegationAllowedSid -Ace $aces
    $sids = @($allowed.Sid)
    $resolved = foreach ($sid in $sids) {
        $label = $TrusteeName[$sid]
        if ($label) { $label } else { $sid }
    }
    $parsed = ($sids.Count -gt 0) -or ($aces.Type -notcontains 'Other')
    return [pscustomobject]@{
        Parsed    = $parsed
        Principal = @($resolved)
        Unsettled = [bool]$allowed.Unsettled
    }
}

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
