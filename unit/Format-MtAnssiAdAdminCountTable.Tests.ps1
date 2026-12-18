BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-RenderedTable {
        param([object[]] $Finding)
        InModuleScope Maester -Parameters @{ Finding = $Finding } {
            Format-MtAnssiAdAdminCountTable -Finding $Finding
        }
    }

    function New-Finding {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name, [int] $Level)
        [PSCustomObject]@{
            Name = $Name; Type = 'User'; Enabled = $true; AdminCount = $Level -eq 1 ? 1 : 0
            Level = $Level; DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
        }
    }
}

Describe 'Format-MtAnssiAdAdminCountTable' {
    It 'lists level 1 before level 3, then by name, with the five columns' {
        $table = Get-RenderedTable -Finding @(
            (New-Finding -Name 'zed' -Level 3), (New-Finding -Name 'beta' -Level 1),
            (New-Finding -Name 'alpha' -Level 3))

        $table | Should -Match '\| Type \| Account \| Enabled \| adminCount \| ANSSI grade \|'
        $table | Should -Match '(?s)\| beta \| True \| 1 \| 1 \|.*\| alpha \| True \| 0 \| 3 \|'
        $table | Should -Match '(?s)\| alpha .*\| zed '
    }

    It 'escapes markdown in the name' {
        $evil = New-Finding -Name '[click](https://evil.example)' -Level 3
        $table = Get-RenderedTable -Finding @($evil)

        $table | Should -Match ([regex]::Escape('\[click\]\('))
        $table | Should -Not -Match ([regex]::Escape('[click](https://evil.example)'))
    }
}
