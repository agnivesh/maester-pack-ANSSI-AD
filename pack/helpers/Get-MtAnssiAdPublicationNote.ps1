function Get-MtAnssiAdPublicationNote {
    <#
    .SYNOPSIS
    Names the reported templates that a CA trusted for logon publishes.

    .DESCRIPTION
    A template that a CA trusted for logon publishes, and whose requests need no approval, can be
    used for the attack today. The others are reported too: they would be usable as soon as such a
    CA publishes them, or once the request is approved (Get-MtAnssiAdApprovalNote names these).
    When some findings are for templates of the first kind, returns a note that starts with a
    blank line and names each of them once, in alphabetical order, escaped for markdown. Returns
    an empty string otherwise.

    .PARAMETER Finding
    The rows of Get-MtAnssiAdEnrollmentFinding.

    .EXAMPLE
    Get-MtAnssiAdPublicationNote -Finding $findings

    Returns the note, or an empty string when no reported template is published that way.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Finding
    )

    $live = @($Finding | Where-Object { $_.Trusted -and -not $_.ApprovalRequired } |
            ForEach-Object { $_.Name } | Sort-Object -Unique |
            ForEach-Object { Get-MtSafeMarkdown $_ })
    if ($live.Count -eq 0) { return '' }

    return "`n`nA CA trusted for logon publishes these templates and issues the certificates " +
        "without an approval, so the attack works today: $($live -join ', ')."
}
