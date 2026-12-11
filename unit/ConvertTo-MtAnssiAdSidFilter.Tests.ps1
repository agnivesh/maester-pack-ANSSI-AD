BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertTo-SidFilter {
        param([AllowNull()] [AllowEmptyString()] [string] $Sid)
        InModuleScope Maester -Parameters @{ Sid = $Sid } {
            param($Sid)
            ConvertTo-MtAnssiAdSidFilter -Sid $Sid
        }
    }
}

Describe 'ConvertTo-MtAnssiAdSidFilter' {
    It 'writes <Sid> as escaped bytes' -ForEach @(
        @{ Sid = 'S-1-5-32-554'; Expected = '\01\02\00\00\00\00\00\05\20\00\00\00\2a\02\00\00' }
        @{ Sid = 'S-1-5-7'; Expected = '\01\01\00\00\00\00\00\05\07\00\00\00' }
        @{
            Sid      = 'S-1-5-21-4294967295-1-256-571'
            Expected = '\01\05\00\00\00\00\00\05\15\00\00\00\ff\ff\ff\ff\01\00\00\00' +
            '\00\01\00\00\3b\02\00\00'
        }
        @{ Sid = 's-1-5-7'; Expected = '\01\01\00\00\00\00\00\05\07\00\00\00' }
    ) {
        ConvertTo-SidFilter -Sid $Sid | Should -BeExactly $Expected
    }

    It 'throws for <Name>' -ForEach @(
        @{ Name = 'text that is not a SID'; Sid = 'Domain Admins' }
        @{ Name = 'a SID without an authority'; Sid = 'S-1' }
        @{ Name = 'revision 2'; Sid = 'S-2-5-7' }
        @{ Name = 'a sub-authority above 32 bits'; Sid = 'S-1-5-4294967296' }
        @{ Name = 'a hex authority'; Sid = 'S-1-0x5-7' }
        @{ Name = 'an authority above 48 bits'; Sid = 'S-1-281474976710656-7' }
        @{ Name = 'more than 15 sub-authorities'; Sid = 'S-1-5' + ('-1' * 16) }
        @{ Name = 'an empty string'; Sid = '' }
        @{ Name = 'a filter injection'; Sid = 'S-1-5-7)(objectClass=*' }
    ) {
        { ConvertTo-SidFilter -Sid $Sid } | Should -Throw '*is not a SID*'
    }
}
