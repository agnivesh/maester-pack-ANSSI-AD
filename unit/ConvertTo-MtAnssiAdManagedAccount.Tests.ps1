BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # The date 2026-01-02T00:00:00Z as a FILETIME.
    $date = [datetime]::SpecifyKind([datetime]'2026-01-02', 'Utc')
    $script:filetime = [string]$date.ToFileTimeUtc()

    function ConvertTo-Account {
        param(
            [hashtable] $Attribute,
            [string] $Dn = 'CN=g1,CN=Managed Service Accounts,DC=c,DC=com'
        )
        InModuleScope Maester -Parameters @{ Dn = $Dn; Attribute = $Attribute } {
            param($Dn, $Attribute)
            $row = [PSCustomObject]@{ DistinguishedName = $Dn; Attribute = $Attribute }
            ConvertTo-MtAnssiAdManagedAccount -Row $row
        }
    }
}

Describe 'ConvertTo-MtAnssiAdManagedAccount' {
    It 'types the account by its class: <Class>' -ForEach @(
        @{ Class = 'msDS-GroupManagedServiceAccount'; Type = 'gMSA' }
        @{ Class = 'msDS-ManagedServiceAccount'; Type = 'MSA' }
        @{ Class = 'msDS-DelegatedManagedServiceAccount'; Type = 'dMSA' }
    ) {
        $account = ConvertTo-Account -Attribute @{ objectClass = @('top', 'computer', $Class) }

        $account.Type | Should -Be $Type
    }

    It 'calls an account that hides its class Unknown' {
        (ConvertTo-Account -Attribute @{ sAMAccountName = @('x$') }).Type | Should -Be 'Unknown'
    }

    It 'reads the name, the enabled state and the dates' {
        $account = ConvertTo-Account -Attribute @{
            sAMAccountName = @('g1$'); userAccountControl = @('4096'); pwdLastSet = @($filetime)
            lastLogonTimestamp = @($filetime)
        }

        $account.Name | Should -Be 'g1$'
        $account.Enabled | Should -Be $true
        $account.PasswordRead | Should -Be $true
        $account.PasswordLastSet.ToString('s') | Should -Be '2026-01-02T00:00:00'
        $account.PasswordLastSet.Kind | Should -Be 'Utc'
        $account.LastLogonDate.ToString('s') | Should -Be '2026-01-02T00:00:00'
    }

    It 'reads a disabled account' {
        (ConvertTo-Account -Attribute @{ userAccountControl = @('4098') }).Enabled |
            Should -Be $false
    }

    It 'reads a password that was never set as read, without a date' {
        $account = ConvertTo-Account -Attribute @{ pwdLastSet = @('0') }

        $account.PasswordRead | Should -Be $true
        $account.PasswordLastSet | Should -BeNullOrEmpty
    }

    It 'does not read a value that is <Label>' -ForEach @(
        @{ Label = 'absent'; Value = $null }
        @{ Label = 'not a number'; Value = @('soon') }
        @{ Label = 'beyond the last date'; Value = @('9223372036854775807') }
        @{ Label = 'negative'; Value = @('-5') }
        @{ Label = 'several'; Value = @('1', '2') }
    ) {
        $attribute = @{ sAMAccountName = @('g1$') }
        if ($null -ne $Value) {
            $attribute['pwdLastSet'] = $Value
            $attribute['userAccountControl'] = $Value
        }

        $account = ConvertTo-Account -Attribute $attribute

        $account.PasswordRead | Should -Be $false
        $account.PasswordLastSet | Should -BeNullOrEmpty
        $account.Enabled | Should -BeNullOrEmpty
    }

    It 'takes the sAMAccountName for the name, else the distinguished name' {
        (ConvertTo-Account -Attribute @{} -Dn 'CN=g2,DC=c,DC=com').Name |
            Should -Be 'CN=g2,DC=c,DC=com'
    }
}
