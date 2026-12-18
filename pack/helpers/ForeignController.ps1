function Get-MtAnssiAdForeignController {
    <#
    .SYNOPSIS
    Finds the domain controller entries that have no computer account among the domain controllers
    of the scanned domain, and the host names by which they can be named.

    .DESCRIPTION
    The DomainControllers category holds the entries of the configuration partition, so it lists
    the controllers of every domain of the forest, but only those of the scanned domain have a
    computer account in the collected data (Get-MtAnssiAdDomainController). An entry whose server
    reference is not the computer account of one of those controllers is returned here: it is a
    controller of another domain, or of this one with a computer account that was not returned.

    Returns Host, a hashtable from each DNS name and short name to a label that says which kind of
    controller it names (hashtable keys ignore case, as the directory does); Foreign, the number
    of entries with a host name; Other, the number of those that are in another domain or in an
    unknown one; and Unmatched, the number of entries without a host name, which no target can be
    matched to.

    The KDC looks a short name up in its own domain first and in the global catalog next. A short
    name is therefore not a controller of another domain when a computer of the scanned domain has
    that name, so it is left out of Host then. A full DNS name is never left out.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Controller
    The domain controllers of the scanned domain, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdForeignController -Computer $computers -Controller $controllers `
        -DomainController $entries

    Returns the host names of the controllers that have no computer account in this domain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    $result = [pscustomobject]@{
        Host = @{}; Foreign = 0; Other = 0; Unmatched = 0; ShortLabel = @{}
    }
    $own = @{}
    foreach ($item in $Controller) { $own[[string]$item.DistinguishedName] = $true }
    $ownDomain = Get-MtAnssiAdDnDomain -DistinguishedName (
        [string]@($Controller)[0].DistinguishedName)
    $local = Get-MtAnssiAdLocalComputerName -Computer $Computer

    foreach ($entry in $DomainController) {
        if ($own.ContainsKey([string]$entry.ServerReference)) { continue }
        Add-MtAnssiAdForeignEntry -Result $result -Entry $entry -OwnDomain $ownDomain `
            -LocalName $local
    }
    return $result
}

function Get-MtAnssiAdLocalComputerName {
    <#
    .SYNOPSIS
    Collects the names of the computer accounts of the scanned domain, without the dollar sign.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdLocalComputerName -Computer $computers

    Returns a hashtable whose keys are the names, without regard to case.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $local = @{}
    foreach ($item in $Computer) {
        foreach ($name in @($item.Name, $item.SamAccountName)) {
            if ($name) { $local[([string]$name).TrimEnd('$')] = $true }
        }
    }
    return $local
}

function Add-MtAnssiAdForeignEntry {
    <#
    .SYNOPSIS
    Adds the host names of one domain controller entry to the result of
    Get-MtAnssiAdForeignController.

    .PARAMETER Result
    The result being built: Host, Foreign, Other, Unmatched and ShortLabel (the domains of each
    short name, kept so that a name shared by several domains names all of them).

    .PARAMETER Entry
    The domain controller entry.

    .PARAMETER OwnDomain
    The DNS name of the scanned domain.

    .PARAMETER LocalName
    The names of the computers of the scanned domain, as Get-MtAnssiAdLocalComputerName returns.

    .EXAMPLE
    Add-MtAnssiAdForeignEntry -Result $result -Entry $entry -OwnDomain 'contoso.com' `
        -LocalName $local

    Adds the DNS name and the short name of the entry to Host.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [object] $Entry,
        [AllowEmptyString()] [string] $OwnDomain,
        [Parameter(Mandatory)] [hashtable] $LocalName
    )

    $domain = Get-MtAnssiAdDnDomain -DistinguishedName ([string]$Entry.ServerReference)
    $label = Get-MtAnssiAdForeignLabel -Domain $domain -OwnDomain $OwnDomain
    $dnsName = ([string]$Entry.DnsHostName).TrimEnd('.')
    if ($dnsName) {
        $Result.Host[$dnsName] = $label
        $Result.Foreign++
        if ($domain -ne $OwnDomain) { $Result.Other++ }
    } else {
        $Result.Unmatched++
    }
    $short = [string]$Entry.Name
    if (-not $short) { $short = ($dnsName -split '\.')[0] }
    if (-not $short -or $LocalName.ContainsKey($short)) { return }
    if (-not $Result.ShortLabel.ContainsKey($short)) { $Result.ShortLabel[$short] = @() }
    $Result.ShortLabel[$short] = @($Result.ShortLabel[$short] + $domain | Sort-Object -Unique)
    $Result.Host[$short] = $label
    if ($Result.ShortLabel[$short].Count -gt 1) {
        $Result.Host[$short] = 'domain controller of another domain, one of: ' +
        ($Result.ShortLabel[$short] -join ', ')
    }
}

function Add-MtAnssiAdForeignHost {
    <#
    .SYNOPSIS
    Adds the host names of the domain controllers of other domains to the lookup of the targets
    that are privileged, and returns what each of them is.

    .DESCRIPTION
    A name that the lookup already holds, such as the name of a controller of this domain, is left
    as it is and not returned.

    .PARAMETER Names
    The object returned by Get-MtAnssiAdControllerName; its Host is extended.

    .PARAMETER ForeignHost
    The host names and their labels, as Host of Get-MtAnssiAdForeignController.

    .EXAMPLE
    $label = Add-MtAnssiAdForeignHost -Names $names -ForeignHost $foreign.Host

    Returns a hashtable from host name to label.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object] $Names,
        [Parameter(Mandatory)] [hashtable] $ForeignHost
    )

    $label = @{}
    foreach ($key in $ForeignHost.Keys) {
        if ($Names.Host.ContainsKey($key)) { continue }
        $label[$key] = $ForeignHost[$key]
        $Names.Host[$key] = $true
    }
    return $label
}

function Get-MtAnssiAdForeignLabel {
    <#
    .SYNOPSIS
    Says what kind of domain controller an entry without a computer account in the scanned domain
    is.

    .PARAMETER Domain
    The DNS name of the domain in the server reference of the entry, or an empty string.

    .PARAMETER OwnDomain
    The DNS name of the scanned domain.

    .EXAMPLE
    Get-MtAnssiAdForeignLabel -Domain 'child.contoso.com' -OwnDomain 'contoso.com'

    Returns 'domain controller of another domain: child.contoso.com'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string] $Domain,
        [AllowEmptyString()] [string] $OwnDomain
    )

    if (-not $Domain) { return 'domain controller of an unknown domain' }
    if ($Domain -eq $OwnDomain) {
        return 'domain controller of this domain, computer account not returned'
    }
    return "domain controller of another domain: $Domain"
}

function Get-MtAnssiAdGuidControllerTarget {
    <#
    .SYNOPSIS
    Returns the delegation targets that name a domain controller by the GUID of its directory
    service object and that no domain controller account of the scanned domain holds.

    .DESCRIPTION
    The forms are ldap/<guid>._msdcs.<forest> and the replication service
    E3514235-4B06-11D1-AB04-00C04FC2DCD2/<guid>/<domain>. A domain controller of the scanned
    domain holds its names as service principal names, so a name in that form whose GUID no such
    account holds names a domain controller of another domain, or one that no longer exists. The
    GUIDs are compared without regard to case, and not the whole names, so that a trailing dot or
    another domain part does not make a controller of this domain look unknown. The GUID of
    a controller of another domain is not in the data Maester collects.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with msDS-AllowedToDelegateTo.

    .PARAMETER ControllerSpn
    A hashtable whose keys are the service principal names of the domain controller accounts, as
    returned in Spn by Get-MtAnssiAdControllerName.

    .EXAMPLE
    Get-MtAnssiAdGuidControllerTarget -Row $rows -ControllerSpn $names.Spn

    Returns the targets in GUID form that match no controller account.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [hashtable] $ControllerSpn
    )

    $guid = '(?<g>[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})'
    $form = "(?i)^(?:ldap/$guid\._msdcs\.|E3514235-4B06-11D1-AB04-00C04FC2DCD2/$guid(?:/|\z))"
    $known = @{}
    foreach ($spn in $ControllerSpn.Keys) {
        if ($spn -match $form) { $known[$Matches['g']] = $true }
    }
    foreach ($item in $Row) {
        foreach ($spn in @($item.Attribute['msDS-AllowedToDelegateTo'])) {
            if ($spn -match $form -and -not $known.ContainsKey($Matches['g'])) { $spn }
        }
    }
}

function Select-MtAnssiAdTransitionRow {
    <#
    .SYNOPSIS
    Keeps the accounts that may have protocol transition.

    .DESCRIPTION
    An account whose userAccountControl was read and lacks TRUSTED_TO_AUTH_FOR_DELEGATION
    (0x1000000) cannot use protocol transition, whatever its targets are, and is left out.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with userAccountControl.

    .EXAMPLE
    Select-MtAnssiAdTransitionRow -Row $rows

    Returns the rows whose flags were not read or have protocol transition.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    foreach ($item in $Row) {
        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        if ($null -eq $flags -or ($flags -band 0x1000000) -ne 0) { $item }
    }
}

function Format-MtAnssiAdForeignController {
    <#
    .SYNOPSIS
    Writes what ANSSI-AD-008 and ANSSI-AD-010 considered about the domain controllers of other
    domains, and why they cannot pass.

    .DESCRIPTION
    Returns Note and Gap. Note says that the controllers of other domains were considered by host
    name only and that the accounts of other domains are not read; it is empty when the forest has
    no entry besides the controllers of this domain. Gap says why a check must not pass, and is
    empty when no account has a delegation: entries without a host name cannot be matched, and a
    target that names a controller by GUID may be one of another domain.

    .PARAMETER Foreign
    The object returned by Get-MtAnssiAdForeignController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with msDS-AllowedToDelegateTo.

    .PARAMETER ControllerSpn
    A hashtable whose keys are the service principal names of the domain controller accounts.

    .EXAMPLE
    Format-MtAnssiAdForeignController -Foreign $foreign -Row $rows -ControllerSpn $names.Spn

    Returns the note and the gap.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Foreign,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [hashtable] $ControllerSpn
    )

    $text = [pscustomobject]@{ Note = ''; Gap = '' }
    if ($Foreign.Foreign + $Foreign.Unmatched -gt 0) {
        $text.Note = 'Domain controllers considered: those of this domain, and by host name ' +
        "only those of other domains ($($Foreign.Other)). Accounts of other domains are not " +
        'read: run the pack there.'
    }
    if (@($Row).Count -eq 0) { return $text }

    $parts = @()
    if ($Foreign.Unmatched -gt 0) {
        $parts += "$($Foreign.Unmatched) domain controller entries have no host name, so a " +
        'delegation to them by its full host name cannot be recognized.'
    }
    $guidTarget = @(Get-MtAnssiAdGuidControllerTarget -Row $Row -ControllerSpn $ControllerSpn)
    if ($guidTarget.Count -gt 0 -and $Foreign.Foreign + $Foreign.Unmatched -gt 0) {
        $parts += "$($guidTarget.Count) targets name a domain controller by GUID that no " +
        'domain controller account of this domain holds; it may be one of another domain.'
    }
    $text.Gap = $parts -join ' '
    return $text
}

function Get-MtAnssiAdTargetLabel {
    <#
    .SYNOPSIS
    Maps the delegation targets that name a domain controller without a computer account in this
    domain to what that controller is.

    .PARAMETER Target
    The privileged service principal names of one account.

    .PARAMETER Label
    A hashtable from host name to label, as Get-MtAnssiAdForeignController returns in Host.

    .EXAMPLE
    Get-MtAnssiAdTargetLabel -Target 'ldap/dc2.child.contoso.com' -Label $foreign.Host

    Returns a hashtable with that name as its only key.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Target,

        [Parameter(Mandatory)]
        [hashtable] $Label
    )

    $labelOf = @{}
    foreach ($spn in $Target) {
        $hostName = Get-MtAnssiAdSpnHost -ServicePrincipalName $spn
        if ($Label.ContainsKey($hostName)) { $labelOf[[string]$spn] = $Label[$hostName] }
    }
    return $labelOf
}

function Format-MtAnssiAdDelegationTarget {
    <#
    .SYNOPSIS
    Writes the privileged targets of one account for the result table.

    .DESCRIPTION
    Joins the targets with commas. A target on a domain controller without a computer account in
    this domain is followed by what it is, in parentheses. The text is not escaped here.

    .PARAMETER Account
    An account returned by Get-MtAnssiAdPrivilegedDelegation.

    .EXAMPLE
    Format-MtAnssiAdDelegationTarget -Account $account

    Returns 'ldap/dc2.child.contoso.com (domain controller of another domain: child.contoso.com)'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Account
    )

    $label = $Account.TargetLabel
    $text = foreach ($spn in @($Account.Target)) {
        if ($label -and $label.ContainsKey([string]$spn)) { "$spn ($($label[[string]$spn]))" }
        else { $spn }
    }
    return $text -join ', '
}
