BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/KeyCredentialFixture.ps1"

    $script:device = [guid]'11111111-2222-3333-4444-555555555555'

    function Read-Credential {
        param([string] $Value)
        InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertFrom-MtAnssiAdKeyCredential -Value $Value
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdKeyCredential' {
    It 'reads usage, source, device and creation time of a value' {
        $read = Read-Credential (New-KeyCredentialValue -Usage 1 -Source 0 -Device $device)

        $read.Valid | Should -BeTrue
        $read.Usage | Should -Be 1
        $read.Source | Should -Be 0
        $read.DeviceId | Should -Be '11111111-2222-3333-4444-555555555555'
        $read.Created | Should -Be ([datetime]::new(2026, 3, 1, 0, 0, 0, [DateTimeKind]::Utc))
    }

    It 'reads the source and usage numbers as they are' {
        $read = Read-Credential (New-KeyCredentialValue -Usage 7 -Source 1)

        $read.Usage | Should -Be 7
        $read.Source | Should -Be 1
    }

    It 'gives no device for an all-zero device id' {
        (Read-Credential (New-KeyCredentialValue)).DeviceId | Should -Be ''
    }

    It 'reads a creation time that is no FILETIME as absent, and does not throw' {
        $read = Read-Credential (New-KeyCredentialValue -CreatedTicks ([long]::MaxValue))

        $read.Valid | Should -BeTrue
        $read.Created | Should -BeNullOrEmpty
    }

    It 'is not valid, and does not throw, for a stated length beyond the integer range' {
        $read = Read-Credential 'B:99999999999:00020000:CN=a,DC=b'

        $read.Valid | Should -BeFalse
    }

    It 'is not valid: <Name>' -ForEach @(
        @{ Name = 'text that is no DN-Binary value'; Kind = 'text'; Value = 'garbage' }
        @{ Name = 'an empty value'; Kind = 'text'; Value = '' }
        @{ Name = 'a hex part that is not hex'; Kind = 'text'; Value = 'B:4:ZZZZ:CN=a,DC=b' }
        @{ Name = 'a length that does not match'; Kind = 'text'; Value = 'B:10:0002:CN=a,DC=b' }
        @{ Name = 'another version'; Kind = 'version' }
        @{ Name = 'an entry cut short'; Kind = 'truncated' }
        @{ Name = 'no key usage entry'; Kind = 'nousage' }
    ) {
        $text = switch ($Kind) {
            'text' { $Value }
            'version' { New-KeyCredentialValue -Version 0x100 }
            'truncated' { New-KeyCredentialValue -Truncate }
            'nousage' { New-KeyCredentialValue -NoUsage }
        }
        $read = Read-Credential $text

        $read.Valid | Should -BeFalse
        $read.Reason | Should -Not -BeNullOrEmpty
    }
}
