function Get-MtAnssiAdServerDoubt {
    <#
    .SYNOPSIS
    Names the computers that may be stale servers, and says when a check of the servers cannot
    pass.

    .DESCRIPTION
    A server is recognized by its operating system. A computer without one, that is not known to
    be disabled and that would be a finding if it were a server (its date is before the cutoff or
    absent), may be a server. Such computers do not prevent a pass, because some devices never
    fill the attribute; the result names them. They prevent it only when no domain controller
    shows an operating system either: the identity then probably cannot read the attribute.
    Managed service accounts are computers by class but no servers: those in ServiceAccount are
    left out.

    Returns Note, the sentences that count these computers and name the servers that could not be
    assessed, starting with a space; Table, all these computers; and Reason, why the check must be
    skipped when it has no finding, with the table. Each is an empty text when there is nothing.

    .PARAMETER Server
    The result of Get-MtAnssiAdServer.

    .PARAMETER Attribute
    The date attribute that the check judges, PasswordLastSet or LastLogonDate.

    .PARAMETER Cutoff
    Computers whose date is before this date are stale.

    .PARAMETER EnabledCount
    The number of enabled servers that the check found.

    .PARAMETER ServiceAccount
    The accounts collected for the ServiceAccounts category. Null or empty leaves nobody out.

    .PARAMETER Unread
    The servers that the check could not assess. They prevent a pass.

    .PARAMETER UnreadText
    What was not read of them, as the end of a sentence.

    .EXAMPLE
    Get-MtAnssiAdServerDoubt -Server $found -Attribute LastLogonDate -Cutoff $date -EnabledCount 3 `
        -ServiceAccount $adState.ServiceAccounts -Unread @() `
        -UnreadText 'their userAccountControl was not read'

    Returns empty texts in Note and Reason when every computer shows its operating system.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Server,

        [Parameter(Mandatory)]
        [ValidateSet('PasswordLastSet', 'LastLogonDate')]
        [string] $Attribute,

        [Parameter(Mandatory)] [datetime] $Cutoff,

        [Parameter(Mandatory)] [int] $EnabledCount,

        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()]
        [object[]] $ServiceAccount,

        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()]
        [object[]] $Unread,

        [Parameter(Mandatory)]
        [string] $UnreadText
    )

    $managed = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($ServiceAccount.DistinguishedName | Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $candidate = @($Server.NoSystem | Where-Object {
            $_.Enabled -ne $false -and -not $managed.Contains([string]$_.DistinguishedName) })
    $possible = @((Get-MtAnssiAdStaleComputer -Computer $candidate -Attribute $Attribute `
                -Cutoff $Cutoff -NullIsStale -IncludeDisabled).Stale)
    $what = @{ PasswordLastSet = 'password change'; LastLogonDate = 'logon' }[$Attribute]
    $table = Format-MtAnssiAdPossibleServer -Stale $possible -DateHeader "Last $what"
    $note = ''
    if ($possible.Count -gt 0) {
        $note = " Not judged: $($possible.Count) computers whose last $what is too old or " +
        'has no date, and whose operatingSystem has no value in the collected data. They may be ' +
        'servers: see the table of these computers.'
    }

    $reason = ''
    if ($Unread.Count -gt 0) {
        $note = " $($Unread.Count) of $($Server.Server.Count) servers could not be assessed " +
        "($(Format-MtAnssiAdObjectName -InputObject $Unread)): $UnreadText.$note"
        $reason = $note.Trim()
    } elseif ($note -and -not $Server.ControllerSystem) {
        $reason = "No domain controller shows an operating system either: the identity probably " +
        "cannot read the attribute, so servers cannot be recognized.$note"
    } elseif ($EnabledCount -eq 0) {
        $reason = "No enabled server computer account was found in the collected data.$note"
    }
    if ($reason) { $reason += $table }
    return [pscustomobject]@{ Note = $note; Table = $table; Reason = $reason }
}
