BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertTo-Account {
        param([hashtable] $Attribute)
        $row = [PSCustomObject]@{
            DistinguishedName = 'CN=a,CN=Users,DC=contoso,DC=com'; Attribute = $Attribute }
        InModuleScope Maester -Parameters @{ Row = $row } {
            ConvertTo-MtAnssiAdAdminCountRow -Row $Row
        }
    }
}

Describe 'ConvertTo-MtAnssiAdAdminCountRow' {
    It 'reads the name, the type, the enabled state and the adminCount of a user' {
        $account = ConvertTo-Account -Attribute @{
            adminCount = @('1'); userAccountControl = @('512'); sAMAccountName = @('a')
            objectClass = @('top', 'person', 'user') }

        $account.Name | Should -Be 'a'
        $account.Type | Should -Be 'User'
        $account.Enabled | Should -BeTrue
        $account.AdminCount | Should -Be 1
        $account.DistinguishedName | Should -Be 'CN=a,CN=Users,DC=contoso,DC=com'
    }

    It 'reads a disabled computer' {
        $account = ConvertTo-Account -Attribute @{
            adminCount = @('0'); userAccountControl = @('4098'); sAMAccountName = @('PC$')
            objectClass = @('top', 'person', 'user', 'computer') }

        $account.Type | Should -Be 'Computer'
        $account.Enabled | Should -BeFalse
        $account.AdminCount | Should -Be 0
    }

    It 'gives no enabled state when userAccountControl was not read (<Uac>)' -ForEach @(
        @{ Uac = @() }
        @{ Uac = @('0') }
        @{ Uac = @('x') }
    ) {
        $account = ConvertTo-Account -Attribute @{
            adminCount = @('1'); userAccountControl = $Uac }

        $account.Enabled | Should -BeNullOrEmpty
    }

    It 'gives no adminCount for <Value>' -ForEach @(
        @{ Value = @() }
        @{ Value = @('') }
        @{ Value = @('x') }
        @{ Value = @('2') }
        @{ Value = @('-1') }
    ) {
        (ConvertTo-Account -Attribute @{ adminCount = $Value }).AdminCount | Should -BeNullOrEmpty
    }
}
