BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Format-Table084 {
        param([object[]] $Object)
        InModuleScope Maester -Parameters @{ Object = $Object } {
            Format-MtAnssiAdFutureDateTable -Object $Object
        }
    }

    function New-Object084 {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name = 'ghost', [AllowNull()] [object] $Created)
        [PSCustomObject]@{
            Name = $Name; DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Which = 'whenChanged'; Created = $Created
            Changed = [datetime]::new(2027, 1, 1, 8, 30, 15, [DateTimeKind]::Utc)
        }
    }
}

Describe 'Format-MtAnssiAdFutureDateTable' {
    It 'shows the object, the date after the limit and both dates to the second' {
        $created = [datetime]::new(2026, 10, 1, 0, 0, 0, [DateTimeKind]::Utc)

        $table = Format-Table084 -Object @(New-Object084 -Created $created)

        $table | Should -Match '\| Domain \| Object \| Date after the limit \|'
        $table | Should -Match '\| ghost \| whenChanged \| 2026-10-01 00.?:00.?:00 \|'
        $table | Should -Match '2027-01-01 08.?:30.?:15 \|'
    }

    It 'leaves an unreadable date empty' {
        $table = Format-Table084 -Object @(New-Object084 -Created $null)

        $table | Should -Match '\| ghost \| whenChanged \|  \|'
    }

    It 'escapes markdown in the name' {
        $table = Format-Table084 -Object @(New-Object084 -Name '[click](https://evil.example)')

        $table | Should -Not -Match ([regex]::Escape('[click](https://evil.example)'))
    }
}
