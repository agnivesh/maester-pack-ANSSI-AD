function Test-MtAnssiAdAllowAceCandidate {
    <#
    .SYNOPSIS
    Tells whether an allow ACE is a candidate for rule evaluation on an object.

    .DESCRIPTION
    Skips non-allow entries, entries whose mask holds none of the rule bits, inherit-only entries
    that cannot propagate to carried classes, and entries whose trustee is trusted.

    .PARAMETER Ace
    The access control entry.

    .PARAMETER RuleBit
    The bits of Get-MtAnssiAdAceRuleBit.

    .PARAMETER UntrustedSid
    The SIDs that are not trusted, from Select-MtAnssiAdUntrustedSid.

    .PARAMETER HasCarried
    Whether the object has carried classes that can inherit entries.

    .EXAMPLE
    Test-MtAnssiAdAllowAceCandidate -Ace $ace -RuleBit $bits -UntrustedSid $set -HasCarried $true

    Returns $true when the allow ACE should be checked against the rule table.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [Parameter(Mandatory)]
        [uint32] $RuleBit,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $UntrustedSid,

        [Parameter(Mandatory)]
        [bool] $HasCarried
    )

    if ($Ace.Type -ne 'Allow' -or ($Ace.Mask -band $RuleBit) -eq 0) { return $false }
    if ($Ace.InheritOnly -and (-not $Ace.Inherits -or -not $HasCarried)) { return $false }
    return $UntrustedSid.Contains([string]$Ace.Sid)
}
