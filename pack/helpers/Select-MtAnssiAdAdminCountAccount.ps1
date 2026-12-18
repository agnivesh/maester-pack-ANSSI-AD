function Select-MtAnssiAdAdminCountAccount {
    <#
    .SYNOPSIS
    Finds the accounts with adminCount 0, and those with adminCount 1 that are in no protected
    group.

    .DESCRIPTION
    Takes the accounts that have an adminCount (a search with the filter (adminCount=*)) and
    returns Finding and Unassessed.

    Level 3 (ANSSI): every account with adminCount 0 is a finding, enabled or not, privileged or
    not.

    Level 1 (ANSSI): an enabled account with adminCount 1 is a finding unless it is in a protected
    group. These are not findings: an account of the privileged accounts of
    Get-MtAnssiAdPrivilegedAccount, the account of one of the other groups that AdminSDHolder
    protects (Cleared: Replicator and Read-only Domain Controllers), the krbtgt account (RID 502
    of this domain, which AdminSDHolder protects without a group) and the krbtgt_ accounts of
    read-only domain controllers (name krbtgt_ and digits). A disabled account is not reported at
    level 1.

    A level 1 candidate is not assessed, and never a finding, when the privileged list may be
    incomplete, when ClearedUnread says the other protected groups were not read, or when its
    userAccountControl was not read. An adminCount that is missing or is not 0 or 1 is not
    assessed.

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with adminCount, userAccountControl, sAMAccountName and
    objectClass.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Cleared
    The distinguished names of the accounts that are in Replicator or Read-only Domain Controllers.

    .PARAMETER ClearedUnread
    True when Cleared could not be read.

    .EXAMPLE
    Select-MtAnssiAdAdminCountAccount -Row $rows -Privileged $privileged -Cleared @() `
        -ClearedUnread $false

    Returns Finding (Name, Type, Enabled, AdminCount, Level, DistinguishedName) and Unassessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Privileged,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Cleared,

        [Parameter(Mandatory)]
        [bool] $ClearedUnread
    )

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $privilegedDn = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    foreach ($item in $Privileged.Account) {
        $null = $privilegedDn.Add([string]$item.DistinguishedName)
    }
    $clearedDn = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    foreach ($dn in $Cleared) { $null = $clearedDn.Add($dn) }
    $krbtgtSid = "$($Privileged.DomainSid)-502"

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Row) {
        $dn = [string]$item.DistinguishedName
        $text = [string]@($item.Attribute['adminCount'])[0]
        $count = 0
        if (-not [int]::TryParse($text, [ref]$count) -or $count -notin 0, 1) {
            $unassessed++
            continue
        }
        $uac = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        $enabled = $null
        if ($null -ne $uac) { $enabled = ($uac -band 2) -eq 0 }
        $name = [string]@($item.Attribute['sAMAccountName'])[0]

        $level = 3
        if ($count -eq 1) {
            $level = 1
            $isKrbtgt = [string]$Privileged.Index.ByDn[$dn].Sid -eq $krbtgtSid -or
                $name -match '^krbtgt_[0-9]+\z'
            if ($privilegedDn.Contains($dn) -or $clearedDn.Contains($dn) -or $isKrbtgt -or
                $enabled -eq $false) { continue }
            if ($null -eq $enabled -or $ClearedUnread -or -not $Privileged.Complete) {
                $unassessed++
                continue
            }
        }
        $type = 'User'
        if (@($item.Attribute['objectClass']) -contains 'computer') { $type = 'Computer' }
        $finding.Add([PSCustomObject]@{
                Name              = $name
                Type              = $type
                Enabled           = $enabled
                AdminCount        = $count
                Level             = $level
                DistinguishedName = $dn
            })
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}
