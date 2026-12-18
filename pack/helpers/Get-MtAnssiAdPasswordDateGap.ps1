function Get-MtAnssiAdPasswordDateGap {
    <#
    .SYNOPSIS
    Tells, for accounts without a password date, which have pwdLastSet 0 and which were not read.

    .DESCRIPTION
    Maester gives no PasswordLastSet when pwdLastSet is 0 (the password was never set or must be
    changed at next logon, as for the disabled Guest account) and also when the value was not
    read. The pack reads the accounts with pwdLastSet 0 itself, with a filter that the domain
    controller evaluates, and reads each value again (ConvertFrom-MtAnssiAdFileTime). An account
    that is among them has NeverSet; any other account without a date is Unread: its password age
    is unknown. When the search fails, every account is Unread and Failure says why.

    .PARAMETER Account
    The accounts without a date, with a DistinguishedName.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Get-MtAnssiAdPasswordDateGap -Account $noDate -Evidence $evidence -SafeIdentity $safe

    Returns NeverSet, Unread (numbers) and Failure (text, empty when the search worked).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    $result = [pscustomobject]@{ NeverSet = 0; Unread = @($Account).Count; Failure = '' }
    if ($result.Unread -eq 0) { return $result }
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -Attribute @('pwdLastSet') `
                -Filter '(&(objectClass=user)(pwdLastSet=0))')
    } catch {
        $result.Failure = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
            -Subject 'The accounts with pwdLastSet 0'
        return $result
    }
    $zero = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $rows) {
        $time = ConvertFrom-MtAnssiAdFileTime -Value $row.Attribute['pwdLastSet']
        if ($time.Read -and $null -eq $time.Date) {
            $null = $zero.Add([string]$row.DistinguishedName)
        }
    }
    $result.NeverSet = @($Account | Where-Object {
            $zero.Contains([string]$_.DistinguishedName) }).Count
    $result.Unread = @($Account).Count - $result.NeverSet
    return $result
}
