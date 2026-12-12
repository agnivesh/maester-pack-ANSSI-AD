function Read-MtAnssiAdObject {
    <#
    .SYNOPSIS
    Reads directory objects with the pack's own search, or says why they were not read.

    .DESCRIPTION
    Runs Search-MtAnssiAdLdap under each search base, as the identity running Maester, and returns
    Row (every entry read, or $null), Note (what was read, how many, and as whom:
    Format-MtAnssiAdReadNote) and Reason, a markdown-safe sentence to skip the test with, $null
    when the rows can be judged:

    - Maester returned no details of its connection or no RootDSE;
    - a search base is empty or ends with a comma: the RootDSE did not name its naming context;
    - a search failed: the error, on one line (Format-MtAnssiAdReadFailure);
    - with RequireRow, no entry was found: every forest holds such objects, so the identity may
      lack read access.

    Each reason that follows a read names the identity and ends with the note about a credential
    Maester was given, if any.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Subject
    What is read, in the plural and without article, for example 'display specifiers'.

    .PARAMETER SearchBase
    The distinguished names to search under, each one with Subtree scope.

    .PARAMETER Filter
    The LDAP filter.

    .PARAMETER Attribute
    The attributes to read as text.

    .PARAMETER BinaryAttribute
    The attributes to read as bytes.

    .PARAMETER RequireRow
    No entry at all is a reason not to judge.

    .EXAMPLE
    $read = Read-MtAnssiAdObject -State $adState -Subject 'display specifiers' -SearchBase $base `
        -Filter '(objectClass=displaySpecifier)' -Attribute 'name' -RequireRow

    Returns the display specifiers in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string[]] $SearchBase,

        [Parameter(Mandatory)]
        [string] $Filter,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Attribute,

        [string[]] $BinaryAttribute = @(),

        [switch] $RequireRow
    )

    $result = [pscustomobject]@{ Row = $null; Note = $null; Reason = $null }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State `
        -Name 'ProtocolEvidence', 'RootDSE'
    if (-not $result.Reason -and @($SearchBase -match '^\s*$|,$').Count -gt 0) {
        $result.Reason = "The RootDSE does not name the naming context to read the $Subject from."
    }
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = @(foreach ($base in $SearchBase) {
                Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                    -Filter $Filter -Attribute $Attribute -BinaryAttribute $BinaryAttribute
            })
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject "The $Subject" -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }

    if ($RequireRow -and $rows.Count -eq 0) {
        $result.Reason = "The pack, reading as $($context.SafeIdentity), found no $Subject. " +
        'Every forest holds them: the identity may lack read access.' + $context.CredentialNote
        return $result
    }
    $result.Row = $rows
    $result.Note = Format-MtAnssiAdReadNote -Subject "The $Subject ($($rows.Count))" `
        -Context $context
    return $result
}
