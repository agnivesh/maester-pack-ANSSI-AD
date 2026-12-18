BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Severity {
        param([AllowNull()] [string[]] $System, [switch] $NoController, [switch] $NoComputer)
        $controller = foreach ($item in $System) {
            [PSCustomObject]@{ Computer = [PSCustomObject]@{ OperatingSystem = $item } }
        }
        Mock Get-MtAnssiAdDomainController -ModuleName Maester -MockWith (
            { @($controller) }.GetNewClosure())
        $state = [PSCustomObject]@{ Computers = @(); DomainControllers = @() }
        if ($NoComputer) { $state.Computers = $null }
        if ($NoController) { $state.DomainControllers = $null }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDmsaSeverity -State $State
        }
    }
}

Describe 'Get-MtAnssiAdDmsaSeverity' {
    It 'is High, level 2, when a domain controller runs Windows Server 2025' {
        $result = Get-Severity -System 'Windows Server 2022 Standard', 'Windows Server 2025 Datacenter'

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
        @{ Case = 'none' }
        @{ Case = 'controllers' }
        @{ Case = 'computers' }
    ) {
        $result = switch ($Case) {
            'none' { Get-Severity -System @() }
            'controllers' { Get-Severity -System 'Windows Server 2022' -NoController }
            'computers' { Get-Severity -System 'Windows Server 2022' -NoComputer }
        }

        $result.Level | Should -Be 2
    }
}
