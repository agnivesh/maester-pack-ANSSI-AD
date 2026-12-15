function Get-MtAnssiAdDfl2012R2Note {
    <#
    .SYNOPSIS
    Returns a warning note when the domain functional level is below Windows Server 2012 R2.

    .DESCRIPTION
    Domain-controller-side enforcement of Protected Users and Authentication Policy Silos requires
    at least the Windows Server 2012 R2 domain functional level (level 6), while client-side
    Protected Users protections still apply on Windows 8.1 / Windows Server 2012 R2 and later
    hosts. When the collected DomainMode is recognized and below 6, this returns a warning sentence
    naming the level and feature; otherwise it returns an empty string.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Feature
    The feature name to include in the note (for example 'Protected Users').

    .EXAMPLE
    Get-MtAnssiAdDfl2012R2Note -State $adState -Feature 'Protected Users'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Feature
    )

    $mode = if ($null -ne $State -and $null -ne $State.Domain) { $State.Domain.DomainMode }
    $level = ConvertTo-MtAnssiAdFunctionalLevel -Mode $mode
    if ($null -ne $level -and $level -lt 6) {
        return "The domain functional level ($mode) is below Windows Server 2012 R2 " +
            "(level 6), which is required for domain-controller-side enforcement of $Feature."
    }
    return ''
}
