function Read-MtAnssiAdObject {
    <#
    .SYNOPSIS
    Reads directory objects with the pack's own search, or says why they were not read.

    .DESCRIPTION
    Runs Search-MtAnssiAdLdap under each search base, as the identity running Maester. Returns Row
    (the entries, or $null), Hidden, Note (what was read, how many, and as whom) and Reason, a
    markdown-safe sentence to skip the test with when Maester returned no details of its
    connection or no RootDSE, the RootDSE did not name the naming context of a search base (it is
    empty or ends with a comma), a search failed, or RequireRow is set and no entry was found.

    With Class, the classes are picked after the search (Split-MtAnssiAdClassRow). Hidden then
    holds the objects that hide their class: a filter on it would miss them without a trace.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Subject
    What is read, in the plural and without article.

    .PARAMETER SearchBase
    The distinguished names to search under, each one with Subtree scope.

    .PARAMETER Filter
    The LDAP filter. The default is true for every object (MS-ADTS 3.1.1.3.1.3.1).

    .PARAMETER Attribute
    The attributes to read as text.

    .PARAMETER BinaryAttribute
    The attributes to read as bytes.

    .PARAMETER Class
    The classes to keep. Attribute must hold objectClass then.

    .PARAMETER RequireRow
    No entry at all is a reason not to judge: every forest holds such objects.

    .EXAMPLE
    $read = Read-MtAnssiAdObject -State $adState -Subject 'display specifiers' -SearchBase $base `
        -Class 'displaySpecifier' -Attribute 'name', 'objectClass' -RequireRow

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

        [string] $Filter = '(objectClass=*)',

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Attribute,

        [string[]] $BinaryAttribute = @(),

        [string[]] $Class = @(),

        [switch] $RequireRow
    )
    $result = [pscustomobject]@{ Row = $null; Hidden = @(); Note = $null; Reason = $null }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'ProtocolEvidence',
    'RootDSE'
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
    $picked = Split-MtAnssiAdClassRow -Row $rows -Class $Class -SearchBase $SearchBase
    $result.Hidden = $picked.Hidden
    $gap = Format-MtAnssiAdHiddenClassGap -Count $picked.Hidden.Count -Kind $Subject
    if ($RequireRow -and $picked.Row.Count -eq 0) {
        $result.Reason = "${gap}The pack, reading as $($context.SafeIdentity), found no " +
        "$Subject. Every forest holds them: the identity may lack read access." +
        $context.CredentialNote
        return $result
    }
    $result.Row = $picked.Row
    $count = $picked.Row.Count
    $result.Note = Format-MtAnssiAdReadNote -Subject "The $Subject ($count)" -Context $context
    return $result
}
