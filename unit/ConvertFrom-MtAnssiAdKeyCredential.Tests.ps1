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

    It 'reads the times of a key from Entra ID in the DateTime binary format' {
        $when = [datetime]::new(2026, 3, 1, 0, 0, 0, [DateTimeKind]::Utc)
        $read = Read-Credential (New-KeyCredentialValue -Source 1 -CreatedTicks $when.ToBinary())

        $read.Created | Should -Be $when
    }

    It 'reads the time of a key from AD as a FILETIME, whatever the binary format would give' {
        $when = [datetime]::new(2026, 3, 1, 0, 0, 0, [DateTimeKind]::Utc)
        $ticks = $when.ToFileTimeUtc()
        $read = Read-Credential (New-KeyCredentialValue -Source 0 -CreatedTicks $ticks)

        $read.Created | Should -Be $when
    }

    It 'reads a time that cannot be decoded for the source as absent, without throwing' {
        $read = Read-Credential (New-KeyCredentialValue -Source 1 -CreatedTicks ([long]::MaxValue))

        $read.Valid | Should -BeTrue
        $read.Created | Should -BeNullOrEmpty
    }

    It 'reads a time of zero as absent for source <Source>: nothing was recorded' -ForEach @(
        @{ Source = 0 }
        @{ Source = 1 }
    ) {
        $read = Read-Credential (New-KeyCredentialValue -Source $Source -CreatedTicks 0)

        $read.Valid | Should -BeTrue
        $read.Created | Should -BeNullOrEmpty
    }

    It 'is not valid without <Name>, and the reason names it' -ForEach @(
        @{ Name = 'KeyID'; Id = '1' }
        @{ Name = 'KeyMaterial'; Id = '3' }
    ) {
        $read = Read-Credential (New-KeyCredentialValue -Omit $Id)

        $read.Valid | Should -BeFalse
        $read.Reason | Should -Match $Name
    }

    It 'is not valid when an identifier repeats: <Name>' -ForEach @(
        @{ Name = 'KeyUsage'; Extra = [byte[]]@(1, 0, 4, 7) }
        @{ Name = 'KeySource'; Extra = [byte[]]@(1, 0, 5, 1) }
        @{ Name = 'DeviceId'; Extra = [byte[]](@(16, 0, 6) + @(9) * 16) }
    ) {
        $read = Read-Credential (New-KeyCredentialValue -ExtraEntry $Extra)

        $read.Valid | Should -BeFalse
        $read.Reason | Should -Match 'repeats'
    }

    It 'gives its own reason: <Name>' -ForEach @(
        @{ Name = 'an odd number of digits'; Value = 'B:3:abc:CN=a,DC=b'; Reason = 'odd number' }
        @{ Name = 'too few digits for a version'; Value = 'B:4:0002:CN=a,DC=b'
            Reason = 'shorter than the version' }
        @{ Name = 'a stated length that differs'; Value = 'B:10:00020000:CN=a,DC=b'
            Reason = 'does not match' }
    ) {
        (Read-Credential $Value).Reason | Should -Match $Reason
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
