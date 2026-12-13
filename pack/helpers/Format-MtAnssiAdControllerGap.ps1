function Format-MtAnssiAdControllerGap {
    <#
    .SYNOPSIS
    Writes the sentence that names the domain controller entries nothing can be looked up from.

    .DESCRIPTION
    The entry of a domain controller in the sites names its computer account (serverReference),
    and its own name gives the site. When the account is missing, not even the domain of the
    controller is known, so it is not judged. A check that judges the sites needs the site too.
    Returns an empty string when every entry has what the check needs; otherwise the number of
    entries and up to three names, escaped.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .PARAMETER NeedSite
    The check needs the site of each domain controller.

    .EXAMPLE
    Format-MtAnssiAdControllerGap -DomainController $adState.DomainControllers

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController,

        [switch] $NeedSite
    )

    $lost = @($DomainController | Where-Object {
            -not $_.ServerReference -or ($NeedSite -and
                $_.DistinguishedName -notmatch ',CN=Servers,CN=.+,CN=Sites,')
        })
    if ($lost.Count -eq 0) { return '' }
    $shown = foreach ($item in ($lost | Select-Object -First 3)) {
        Get-MtSafeMarkdown ([string]$item.DistinguishedName)
    }
    $missing = if ($NeedSite) { 'no computer account or no site' } else { 'no computer account' }
    $more = if ($lost.Count -gt 3) { ', and others' } else { '' }
    return "$($lost.Count) domain controller entries name $missing, so these controllers were " +
    "not assessed: $($shown -join '; ')$more."
}
