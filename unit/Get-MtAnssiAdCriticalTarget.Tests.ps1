BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Target {
        param([bool] $Root = $true)
        InModuleScope Maester -Parameters @{ Root = $Root } {
            param($Root)
            @(Get-MtAnssiAdCriticalTarget -DomainSid 'S-1-5-21-1-2-3' `
                    -NamingContext 'DC=contoso,DC=com' -IsForestRoot:$Root)
        }
    }
}

Describe 'Get-MtAnssiAdCriticalTarget' {
    It 'lists AdminSDHolder, then the accounts and groups ANSSI names, by SID' {
        $target = Get-Target

        @($target.Object) | Should -Be @('AdminSDHolder', 'Administrator (RID 500)',
            'krbtgt (RID 502)', 'Domain Admins (RID 512)', 'Schema Admins (RID 518)',
            'Enterprise Admins (RID 519)')
        $target[0].SearchBase | Should -BeExactly 'CN=System,DC=contoso,DC=com'
        $target[0].Scope | Should -BeExactly 'OneLevel'
        $target[0].Filter | Should -BeExactly '(&(objectClass=container)(cn=AdminSDHolder))'
        $target[1].SearchBase | Should -BeExactly 'DC=contoso,DC=com'
        $target[1].Scope | Should -BeExactly 'Subtree'
        $target[1].Filter | Should -BeExactly (
            '(objectSid=\01\05\00\00\00\00\00\05\15\00\00\00\01\00\00\00\02\00\00\00\03\00\00\00' +
            '\f4\01\00\00)')
    }

    It 'leaves out Schema Admins and Enterprise Admins outside the forest root domain' {
        @((Get-Target -Root $false).Object) | Should -Be @('AdminSDHolder',
            'Administrator (RID 500)', 'krbtgt (RID 502)', 'Domain Admins (RID 512)')
    }
}
