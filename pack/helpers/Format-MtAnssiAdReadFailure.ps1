function Format-MtAnssiAdReadFailure {
    <#
    .SYNOPSIS
    Writes the sentence for a test result when the pack's own read of the directory failed.

    .DESCRIPTION
    A test that catches the error of a read (Search-MtAnssiAdLdap or a search built on it) reports
    the data as not assessed, never as a pass. This gives that sentence: what was not assessed,
    as which identity, and the error on one line, at most 300 characters, escaped for markdown.

    .PARAMETER Subject
    What was read, as the start of the sentence, for example 'User accounts'.

    .PARAMETER ErrorRecord
    The error the read threw ($_ in a catch block).

    .PARAMETER SafeIdentity
    The identity that read, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Format-MtAnssiAdReadFailure -Subject 'User accounts' -ErrorRecord $_ -SafeIdentity $safe

    Returns 'User accounts were not assessed: the pack could not read them as ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    $message = ($ErrorRecord.Exception.Message -replace '\s+', ' ').Trim()
    if ($message.Length -gt 300) { $message = $message.Substring(0, 300) + '...' }
    if ($message.Length -eq 0) { $message = 'The error gave no message.' }
    Write-Verbose "Reading $Subject failed: $message"
    return "$Subject were not assessed: the pack could not read them as $SafeIdentity. " +
        (Get-MtSafeMarkdown $message)
}
