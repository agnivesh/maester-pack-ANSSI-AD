BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Default {
        param([int] $Version)
        InModuleScope Maester -Parameters @{ Version = $Version } {
            param($Version)
            Get-MtAnssiAdSchemaDefaultDescriptor -SchemaVersion $Version
        }
    }
}

Describe 'Get-MtAnssiAdSchemaDefaultDescriptor' {
    It 'returns the four classes for schema version <Version>' -ForEach @(
        @{ Version = 13 }, @{ Version = 30 }, @{ Version = 31 }, @{ Version = 44 }
        @{ Version = 47 }, @{ Version = 56 }
    ) {
        $default = Get-Default -Version $Version

        $default.Keys | Sort-Object |
            Should -Be @('computer', 'group', 'groupPolicyContainer', 'user')
        foreach ($class in $default.Keys) { $default[$class] | Should -Match '^D:' }
    }

    It 'returns nothing for <Name>, which Microsoft does not document' -ForEach @(
        @{ Name = 'Windows Server 2012 R2 (69)'; Version = 69 }
        @{ Name = 'Windows Server 2016 (87)'; Version = 87 }
        @{ Name = 'Windows Server 2022 (88)'; Version = 88 }
        @{ Name = 'Windows Server 2025 (91)'; Version = 91 }
        @{ Name = 'an unknown version (0)'; Version = 0 }
        @{ Name = 'a version between two others (50)'; Version = 50 }
    ) {
        Get-Default -Version $Version | Should -BeNullOrEmpty
    }

    It 'gives Windows Server 2003 R2, 2008 R2 and 2012 the value of the release before them' {
        foreach ($pair in @(@(30, 31), @(44, 47), @(44, 56))) {
            $first = Get-Default -Version $pair[0]
            $second = Get-Default -Version $pair[1]
            foreach ($class in $first.Keys) { $second[$class] | Should -Be $first[$class] }
        }
    }

    It 'has the entries that Microsoft documents for the User class' -ForEach @(
        @{ Version = 13; Count = 21; Has560 = $false }
        @{ Version = 30; Count = 23; Has560 = $true }
        @{ Version = 44; Count = 24; Has560 = $true }
    ) {
        $user = (Get-Default -Version $Version)['user']

        ([regex]::Matches($user, '\(')).Count | Should -Be $Count
        ($user -like '*S-1-5-32-560*') | Should -Be $Has560
    }

    It 'has the protected DACL of the group policy container' {
        (Get-Default -Version 56)['groupPolicyContainer'] | Should -Match '^D:P\('
    }

    It 'holds the documented value of <Class> at schema version <Version>' -ForEach @(
        @{ Class = 'user'; Version = 13; Count = 21; Hash = '4d2f01034a89161c' }
        @{ Class = 'user'; Version = 30; Count = 23; Hash = '47fd02e063b41817' }
        @{ Class = 'user'; Version = 31; Count = 23; Hash = '47fd02e063b41817' }
        @{ Class = 'user'; Version = 44; Count = 24; Hash = '9a141fbadd151d71' }
        @{ Class = 'user'; Version = 47; Count = 24; Hash = '9a141fbadd151d71' }
        @{ Class = 'user'; Version = 56; Count = 24; Hash = '9a141fbadd151d71' }
        @{ Class = 'group'; Version = 13; Count = 6; Hash = 'c076e3d65b9c9105' }
        @{ Class = 'group'; Version = 30; Count = 7; Hash = 'c3a66f166a99e58c' }
        @{ Class = 'group'; Version = 31; Count = 7; Hash = 'c3a66f166a99e58c' }
        @{ Class = 'group'; Version = 44; Count = 7; Hash = 'c3a66f166a99e58c' }
        @{ Class = 'group'; Version = 47; Count = 7; Hash = 'c3a66f166a99e58c' }
        @{ Class = 'group'; Version = 56; Count = 7; Hash = 'c3a66f166a99e58c' }
        @{ Class = 'computer'; Version = 13; Count = 15; Hash = 'fbcb08c21b1d5455' }
        @{ Class = 'computer'; Version = 30; Count = 20; Hash = 'a9a9de136d48a3c9' }
        @{ Class = 'computer'; Version = 31; Count = 20; Hash = 'a9a9de136d48a3c9' }
        @{ Class = 'computer'; Version = 44; Count = 20; Hash = 'a9a9de136d48a3c9' }
        @{ Class = 'computer'; Version = 47; Count = 20; Hash = 'a9a9de136d48a3c9' }
        @{ Class = 'computer'; Version = 56; Count = 20; Hash = 'a9a9de136d48a3c9' }
        @{ Class = 'groupPolicyContainer'; Version = 13; Count = 6; Hash = '1eb9f74fb0844d07' }
        @{ Class = 'groupPolicyContainer'; Version = 30; Count = 7; Hash = '151934bb77a30281' }
        @{ Class = 'groupPolicyContainer'; Version = 31; Count = 7; Hash = '151934bb77a30281' }
        @{ Class = 'groupPolicyContainer'; Version = 44; Count = 7; Hash = '151934bb77a30281' }
        @{ Class = 'groupPolicyContainer'; Version = 47; Count = 7; Hash = '151934bb77a30281' }
        @{ Class = 'groupPolicyContainer'; Version = 56; Count = 7; Hash = '151934bb77a30281' }
    ) {
        $sddl = (Get-Default -Version $Version)[$Class]
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($sddl)
        $digest = [System.Security.Cryptography.SHA256]::HashData($bytes)

        ([regex]::Matches($sddl, '\(')).Count | Should -Be $Count
        ([BitConverter]::ToString($digest) -replace '-', '').ToLower().Substring(0, 16) |
            Should -Be $Hash
    }
}
