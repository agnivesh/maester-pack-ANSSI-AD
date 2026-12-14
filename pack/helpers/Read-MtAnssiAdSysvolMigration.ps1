function Read-MtAnssiAdSysvolMigration {
    <#
    .SYNOPSIS
    Reads where the SYSVOL migration from NTFRS to DFS Replication stands, or says why it cannot.

    .DESCRIPTION
    With the pack's own search (Read-MtAnssiAdObject) reads the msDFSR-Flags of
    CN=DFSR-GlobalSettings,CN=System, the msDFSR-Flags of the CN=DFSR-LocalSettings object below
    the account of each domain controller, and the member objects that NTFRS keeps below
    CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System. Settings of other
    computers are left out. The searches start at a container that always exists, because a
    missing search base is an error, not an empty answer.

    Returns Reason (a sentence to skip with, when a read failed), GlobalFlag (the text of the
    global flags, or $null), Local (Name and Value of each controller with local settings),
    FrsMemberCount and Note (what was read, and as whom).

    .PARAMETER State
    The state returned by Get-MtADDomainState, with the Domain category.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    Read-MtAnssiAdSysvolMigration -State $adState -Controller $controllers

    Returns the migration data of SYSVOL.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Controller
    )

    $result = [pscustomobject]@{ Reason = $null; GlobalFlag = $null; Local = @()
        FrsMemberCount = 0; Note = $null }
    $domainDn = [string]$State.RootDSE.DefaultNamingContext
    $system = "CN=System,$domainDn"
    $globalDn = "CN=DFSR-GlobalSettings,$system"
    $replicaDn = "CN=Domain System Volume (SYSVOL share),CN=File Replication Service,$system"
    $replicaFilter = '(cn=' + (ConvertTo-MtAnssiAdLdapFilterValue `
            -Value 'Domain System Volume (SYSVOL share)') + ')'

    $globalRead = Read-MtAnssiAdObject -State $State -Subject 'DFS Replication migration settings' `
        -SearchBase $system -Filter '(cn=DFSR-GlobalSettings)' -Attribute 'msDFSR-Flags'
    $localRead = Read-MtAnssiAdObject -State $State -Subject 'DFS Replication local settings' `
        -SearchBase $domainDn -Filter '(cn=DFSR-LocalSettings)' -Attribute 'msDFSR-Flags'
    $replica = Read-MtAnssiAdObject -State $State -Subject 'NTFRS replica sets' `
        -SearchBase $system -Filter $replicaFilter -Attribute 'name'
    $failed = @($globalRead, $localRead, $replica).Where({ $_.Reason }, 'First')
    if ($failed) {
        $result.Reason = $failed[0].Reason
        return $result
    }

    $globalRow = @($globalRead.Row | Where-Object { $_.DistinguishedName -eq $globalDn })
    if ($globalRow.Count -gt 0) {
        $result.GlobalFlag = [string]@($globalRow[0].Attribute['msDFSR-Flags'])[0]
    }

    $byParent = @{}
    foreach ($item in $localRead.Row) {
        $byParent[($item.DistinguishedName -replace '^CN=DFSR-LocalSettings,', '')] = $item
    }
    $result.Local = @(foreach ($item in $Controller) {
            $row = $byParent[[string]$item.Computer.DistinguishedName]
            if ($row) {
                [pscustomobject]@{ Name = [string]$item.Computer.Name
                    Value = [string]@($row.Attribute['msDFSR-Flags'])[0] }
            }
        })

    if (@($replica.Row | Where-Object { $_.DistinguishedName -eq $replicaDn }).Count -gt 0) {
        $members = Read-MtAnssiAdObject -State $State -Subject 'NTFRS member objects' `
            -SearchBase $replicaDn -Attribute 'name'
        if ($members.Reason) {
            $result.Reason = $members.Reason
            return $result
        }
        $result.FrsMemberCount = @($members.Row |
                Where-Object { $_.DistinguishedName -ne $replicaDn }).Count
    }
    $result.Note = $globalRead.Note
    return $result
}
