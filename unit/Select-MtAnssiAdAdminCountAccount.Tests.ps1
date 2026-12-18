BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:domainSid = 'S-1-5-21-1-2-3'

    function Get-Dn {
        param([string] $Name)
        "CN=$Name,CN=Users,DC=contoso,DC=com"
    }

    # A row of the pack's search: adminCount and userAccountControl as text.
    function New-Row {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param(
            [string] $Name,
            [AllowNull()] [object] $AdminCount = 1,
            [AllowNull()] [object] $Uac = 512,
            [string[]] $Class = @('top', 'person', 'user')
        )
        $attribute = @{ sAMAccountName = @($Name); objectClass = $Class }
        if ($null -ne $AdminCount) { $attribute['adminCount'] = @([string]$AdminCount) }
        if ($null -ne $Uac) { $attribute['userAccountControl'] = @([string]$Uac) }
        [PSCustomObject]@{ DistinguishedName = Get-Dn $Name; Attribute = $attribute }
    }

    # The result of Get-MtAnssiAdPrivilegedAccount: Privileged names the privileged accounts, Rid
    # gives the RID of the accounts the collector returned.
    function New-Privileged {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string[]] $Privileged = @('admin'), [hashtable] $Rid = @{}, [bool] $Complete = $true)
        $byDn = @{}
        foreach ($name in $Rid.Keys) {
            $byDn[(Get-Dn $name)] = [PSCustomObject]@{ Sid = "$script:domainSid-$($Rid[$name])" }
        }
        [PSCustomObject]@{
            Account   = @($Privileged | ForEach-Object {
                    [PSCustomObject]@{ DistinguishedName = (Get-Dn $_).ToUpperInvariant() } })
            Index     = @{ ByDn = $byDn }
            DomainSid = $script:domainSid
            Complete  = $Complete
        }
    }

    function Select-Account {
        param(
            [object[]] $Row,
            [object] $Privileged = (New-Privileged),
            [string[]] $Cleared = @(),
            [bool] $ClearedUnread = $false
        )
        InModuleScope Maester -Parameters @{
            Row = $Row; Privileged = $Privileged; Cleared = $Cleared; ClearedUnread = $ClearedUnread
        } {
            Select-MtAnssiAdAdminCountAccount -Row $Row -Privileged $Privileged `
                -Cleared $Cleared -ClearedUnread $ClearedUnread
        }
    }
}

Describe 'Select-MtAnssiAdAdminCountAccount' {
    Context 'adminCount 1 in no privileged group (ANSSI level 1)' {
        It 'reports an enabled user that is in no privileged group' {
            $split = Select-Account -Row @(New-Row -Name 'ghost')

            @($split.Finding).Count | Should -Be 1
            $split.Finding[0].Name | Should -Be 'ghost'
            $split.Finding[0].Type | Should -Be 'User'
            $split.Finding[0].Enabled | Should -BeTrue
            $split.Finding[0].AdminCount | Should -Be 1
            $split.Finding[0].Level | Should -Be 1
            $split.Unassessed | Should -Be 0
        }

        It 'reports an enabled computer' {
            $split = Select-Account -Row @(New-Row -Name 'OLD$' -Uac 4096 -Class 'computer')

            $split.Finding[0].Type | Should -Be 'Computer'
        }

        It 'leaves out a privileged account, whatever the case of its name' {
            $split = Select-Account -Row @(New-Row -Name 'admin')

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 0
        }

        It 'leaves out an account of another protected group (Replicator, RODC)' {
            $split = Select-Account -Row @(New-Row -Name 'repl') -Cleared @(Get-Dn 'REPL')

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 0
        }

        It 'leaves out the krbtgt account, found by its RID 502' {
            $privileged = New-Privileged -Rid @{ krbtgt = 502 }

            $split = Select-Account -Row @(New-Row -Name 'krbtgt' -Uac 514) -Privileged $privileged

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 0
        }

        It 'does not take an account named krbtgt for the krbtgt account by its name' {
            $privileged = New-Privileged -Rid @{ krbtgt = 1105 }

            $split = Select-Account -Row @(New-Row -Name 'krbtgt') -Privileged $privileged

            @($split.Finding).Count | Should -Be 1
        }

        It 'reports an enabled account named like the krbtgt account of a domain controller' {
            $split = Select-Account -Row @(New-Row -Name 'krbtgt_12345')

            @($split.Finding).Count | Should -Be 1
        }

        It 'does not report the disabled krbtgt account of a read-only domain controller' {
            $split = Select-Account -Row @(New-Row -Name 'krbtgt_12345' -Uac 514)

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 0
        }

        It 'does not report a disabled account at level 1' {
            $split = Select-Account -Row @(New-Row -Name 'off' -Uac 514)

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 0
        }

        It 'does not assess an account whose userAccountControl was not read (<Uac>)' -ForEach @(
            @{ Uac = $null }
            @{ Uac = 0 }
        ) {
            $split = Select-Account -Row @(New-Row -Name 'ghost' -Uac $Uac)

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 1
        }

        It 'does not assess it when the list of privileged accounts may be incomplete' {
            $privileged = New-Privileged -Complete $false

            $split = Select-Account -Row @(New-Row -Name 'ghost') -Privileged $privileged

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 1
        }

        It 'does not assess it when the other protected groups could not be read' {
            $split = Select-Account -Row @(New-Row -Name 'ghost') -ClearedUnread $true

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 1
        }

        It 'still reports an account of level 0 when the list is incomplete' {
            $privileged = New-Privileged -Complete $false

            $split = Select-Account -Row @(New-Row -Name 'zero' -AdminCount 0) `
                -Privileged $privileged

            @($split.Finding).Count | Should -Be 1
        }
    }

    Context 'adminCount 0 (ANSSI level 3)' {
        It 'reports every account with adminCount 0, privileged, disabled or not' -ForEach @(
            @{ Name = 'admin'; Uac = 512 }
            @{ Name = 'off'; Uac = 514 }
            @{ Name = 'nouac'; Uac = $null }
        ) {
            $split = Select-Account -Row @(New-Row -Name $Name -AdminCount 0 -Uac $Uac)

            @($split.Finding).Count | Should -Be 1
            $split.Finding[0].Level | Should -Be 3
            $split.Finding[0].AdminCount | Should -Be 0
            $split.Unassessed | Should -Be 0
        }

        It 'reports a krbtgt account with adminCount 0' {
            $privileged = New-Privileged -Rid @{ krbtgt = 502 }

            $split = Select-Account -Row @(New-Row -Name 'krbtgt' -AdminCount 0) `
                -Privileged $privileged

            @($split.Finding).Count | Should -Be 1
        }
    }

    Context 'values that are not understood' {
        It 'counts adminCount <Value> as not assessed' -ForEach @(
            @{ Value = 'x' }
            @{ Value = 2 }
            @{ Value = -1 }
            @{ Value = '' }
        ) {
            $split = Select-Account -Row @(New-Row -Name 'odd' -AdminCount $Value)

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 1
        }

        It 'counts a row without adminCount as not assessed' {
            $split = Select-Account -Row @(New-Row -Name 'none' -AdminCount $null)

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 1
        }

        It 'returns nothing for no rows' {
            $split = Select-Account -Row @()

            @($split.Finding).Count | Should -Be 0
            $split.Unassessed | Should -Be 0
        }
    }
}
