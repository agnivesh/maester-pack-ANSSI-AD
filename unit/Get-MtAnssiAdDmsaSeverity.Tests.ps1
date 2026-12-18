BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Severity {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Unseen',
            Justification = 'The mock uses it through GetNewClosure.')]
        param([AllowNull()] [string[]] $System, [switch] $NoController, [switch] $NoComputer,
            [string[]] $Unseen = @())
        $controller = @(foreach ($item in $System) {
                [PSCustomObject]@{ Computer = [PSCustomObject]@{ OperatingSystem = $item } }
            })
        Mock Get-MtAnssiAdDomainController -ModuleName Maester -MockWith (
            { $controller }.GetNewClosure())
        Mock Get-MtAnssiAdUnseenController -ModuleName Maester -MockWith (
            { $Unseen }.GetNewClosure())
        $state = [PSCustomObject]@{ Computers = @(); DomainControllers = @() }
        if ($NoComputer) { $state.Computers = $null }
        if ($NoController) { $state.DomainControllers = $null }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDmsaSeverity -State $State -DomainDn 'DC=contoso,DC=com'
        }
    }
}

Describe 'Get-MtAnssiAdDmsaSeverity' {
    It 'is High, level 2, when a domain controller runs Windows Server 2025' {
        $result = Get-Severity -System 'Windows Server 2022 Standard',
            'Windows Server 2025 Datacenter'

        $result.Level | Should -Be 2
        $result.Text | Should -Match '1 of 2 domain controllers run Windows Server 2025'
    }

    It 'is High when the operating system of a domain controller was not read' {
        $result = Get-Severity -System 'Windows Server 2022 Standard', ''

        $result.Level | Should -Be 2
        $result.Text | Should -Match 'was not read'
    }

    It 'is Medium, level 3, when all were read and none runs 2025, and says why' {
        $result = Get-Severity -System 'Windows Server 2022 Standard', 'Windows Server 2019'

        $result.Level | Should -Be 3
        $result.Text | Should -Match 'cannot be used yet'
    }

    It 'is High when no domain controller was found, or the data was not returned' -ForEach @(
        @{ Case = 'none'; Text = 'No domain controller was found' }
        @{ Case = 'controllers'; Text = 'were not returned' }
        @{ Case = 'computers'; Text = 'were not returned' }
    ) {
        $result = switch ($Case) {
            'none' { Get-Severity -System @() }
            'controllers' { Get-Severity -System 'Windows Server 2022' -NoController }
            'computers' { Get-Severity -System 'Windows Server 2022' -NoComputer }
        }

        $result.Level | Should -Be 2
        $result.Text | Should -Match $Text
    }

    It 'is High for a version that is not known to be older, such as a later release' {
        $result = Get-Severity -System 'Windows Server 2028 Datacenter'

        $result.Level | Should -Be 2
        $result.Text | Should -Match 'not a known version older'
    }

    It 'is High, and says the system was not read, for a controller seen only as an entry' {
        $result = Get-Severity -System 'Windows Server 2022 Standard' `
            -Unseen 'CN=DC9,OU=Domain Controllers,DC=contoso,DC=com'

        $result.Level | Should -Be 2
        $result.Text | Should -Match '1 of 2 domain controllers'
        $result.Text | Should -Match 'computer account was not returned'
    }

    It 'asks for the controllers of this domain only' {
        $null = Get-Severity -System 'Windows Server 2022 Standard'

        Should -Invoke Get-MtAnssiAdUnseenController -ModuleName Maester -ParameterFilter {
            $DomainDn -eq 'DC=contoso,DC=com'
        }
    }
}
