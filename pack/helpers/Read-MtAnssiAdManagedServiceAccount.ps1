function Read-MtAnssiAdManagedServiceAccount {
    <#
    .SYNOPSIS
    Finds the managed service accounts of the domain with the pack's own search.

    .DESCRIPTION
    Maester gives no object class for computers, and its ServiceAccounts category lists only the
    group managed service accounts, so the pack searches itself, as the identity running
    Maester: the group (gMSA), standalone (MSA) and delegated (dMSA) managed service accounts,
    by their class and by what only they carry, so that an account that hides its class from the
    reader is found too: msDS-ManagedPasswordInterval (gMSA and dMSA must have it) and
    msDS-HostServiceAccountBL (an MSA installed on a host has it). A standalone account that
    was never installed and hides its class, and an account that hides all of these, are not
    found. A dMSA is hidden from ordinary readers by its default security descriptor.

    Returns Account, one object for each entry (ConvertTo-MtAnssiAdManagedAccount; Type is
    Unknown when the class was not returned), Note, how many entries were read and as whom, and
    Reason, the sentence to skip with when the connection details are missing or the search
    fails. Account is empty when the domain has none.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdManagedServiceAccount -State $adState

    Returns Account, Note and Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State
    )

    $classes = 'msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount',
    'msDS-DelegatedManagedServiceAccount'
    $filter = '(|' + (($classes | ForEach-Object { "(objectClass=$_)" }) -join '') +
    '(msDS-ManagedPasswordInterval=*)(msDS-HostServiceAccountBL=*))'
    $read = Read-MtAnssiAdObject -State $State -Subject 'managed service accounts' `
        -SearchBase ([string]$State.RootDSE.DefaultNamingContext) -Filter $filter `
        -Class $classes -Attribute 'objectClass', 'sAMAccountName', 'userAccountControl',
    'pwdLastSet', 'lastLogonTimestamp'
    $result = [pscustomobject]@{ Account = @(); Note = $read.Note; Reason = $read.Reason }
    if ($read.Reason) { return $result }

    # An entry returned without a class matched by what only these accounts carry.
    $result.Account = @(@($read.Row) + @($read.Hidden) |
            ForEach-Object { ConvertTo-MtAnssiAdManagedAccount -Row $_ })
    $result.Note = Format-MtAnssiAdReadNote -Context (Get-MtAnssiAdReadContext -State $State) `
        -Subject "The managed service accounts ($($result.Account.Count))"
    return $result
}
