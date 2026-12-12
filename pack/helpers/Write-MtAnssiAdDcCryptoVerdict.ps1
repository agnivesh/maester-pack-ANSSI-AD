function Write-MtAnssiAdDcCryptoVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-040 and returns its verdict.

    .DESCRIPTION
    Fails when a domain controller of Get-MtAnssiAdDcCryptoFinding has a finding, with a table
    and the severity of the most severe grade found. Otherwise skips when some controllers could
    not be fully assessed, and passes when all were.

    .PARAMETER Controller
    The objects returned by Get-MtAnssiAdDcCryptoFinding.

    .PARAMETER ReadNote
    The sentence that says how the pack read the attributes.

    .PARAMETER Severity
    The severity to report when the test passes: the most severe the test can raise.

    .EXAMPLE
    Write-MtAnssiAdDcCryptoVerdict -Controller $all -ReadNote $note -Severity 'High'

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [Parameter(Mandatory)]
        [string] $Severity
    )

    $findings = @($Controller | Where-Object { $null -ne $_.Grade })
    $unassessed = @($Controller | Where-Object { -not $_.Assessed }).Count
    $unassessedText = "$unassessed of $($Controller.Count) domain controllers could not be fully " +
    'assessed: their account was not returned by the read, or its encryption types or ' +
    'userAccountControl were not read.'
    Write-Verbose "Domain controllers: $($Controller.Count), findings: $($findings.Count)"

    if ($findings.Count -eq 0 -and $unassessed -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$unassessedText $ReadNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Severity $Severity -Result (
            "All $($Controller.Count) domain controllers support only AES for Kerberos. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Grade, Name) `
        -Column ([ordered]@{
            'Domain controller' = { $_.Name }
            'Type'              = { $_.Type }
            'Encryption types'  = { ConvertTo-MtAnssiAdEncryptionTypeText $_.Types }
            'Findings'          = { $_.Condition }
            'Severity'          = { Get-MtAnssiAdSeverity -Grade $_.Grade }
        })
    $worst = Get-MtAnssiAdSeverity -Grade @($findings | ForEach-Object { $_.Grade })
    $note = if ($unassessed -gt 0) { " $unassessedText" } else { '' }
    Add-MtTestResultDetail -Severity $worst -Result (
        "$($findings.Count) of $($Controller.Count) domain controllers support a weak Kerberos " +
        'encryption algorithm. DES is obsolete, a controller without AES cannot use modern ' +
        "tickets, and RC4 weakens the keys it protects.$note $ReadNote`n`n$table")
    return $false
}
