BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertFrom-Sddl {
        param([string] $Sddl)
        InModuleScope Maester -Parameters @{ Text = $Sddl } {
            param($Text)
            ConvertFrom-MtAnssiAdSddl -Sddl $Text
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdSddl' {
    It 'reads the protection flags and one entry for each ACE of the DACL' {
        $result = ConvertFrom-Sddl ('D:P(A;CI;RPWP;;;DA)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)')

        $result.Flag | Should -Be @('P')
        @($result.Entry).Count | Should -Be 2
        $result.Entry[0].Text | Should -Be '(A;CI;RPWP;;;DA)'
    }

    It 'has no flag for a DACL without one' {
        @((ConvertFrom-Sddl 'D:(A;;GA;;;SY)').Flag).Count | Should -Be 0
    }

    It 'keeps the flags AI and AR in a fixed order' {
        (ConvertFrom-Sddl 'D:ARPAI(A;;GA;;;SY)').Flag | Should -Be @('AI', 'AR', 'P')
    }

    It 'gives the same key for an entry written in another order or case' {
        $guid = 'ab721a53-1e2f-11d0-9819-00aa0040529b'
        $first = (ConvertFrom-Sddl "D:(OA;CIIO;RPWP;$($guid.ToUpper());;da)").Entry[0]
        $second = (ConvertFrom-Sddl "D:(OA;IOCI;WPRP;$guid;;DA)").Entry[0]

        $first.Key | Should -Be $second.Key
    }

    It 'gives the same key for an alias and the SID that it stands for' -ForEach @(
        @{ Alias = 'BA'; Sid = 'S-1-5-32-544' }
        @{ Alias = 'RU'; Sid = 'S-1-5-32-554' }
        @{ Alias = 'SY'; Sid = 'S-1-5-18' }
        @{ Alias = 'WD'; Sid = 'S-1-1-0' }
        @{ Alias = 'AU'; Sid = 'S-1-5-11' }
    ) {
        $alias = (ConvertFrom-Sddl "D:(A;;RP;;;$Alias)").Entry[0].Key
        $sid = (ConvertFrom-Sddl "D:(A;;RP;;;$Sid)").Entry[0].Key

        $alias | Should -Be $sid
    }

    It 'gives different keys when <Field> differs' -ForEach @(
        @{ Field = 'the type'; Other = '(D;;RP;;;DA)' }
        @{ Field = 'the entry flags'; Other = '(A;OI;RP;;;DA)' }
        @{ Field = 'the rights'; Other = '(A;;RPWP;;;DA)' }
        @{ Field = 'the object type'; Other = '(OA;;RP;ab721a53-1e2f-11d0-9819-00aa0040529b;;DA)' }
        @{ Field = 'the trustee'; Other = '(A;;RP;;;EA)' }
        @{ Field = 'the inherited object type'
            Other = '(OA;;RP;;ab721a53-1e2f-11d0-9819-00aa0040529b;DA)' }
    ) {
        $base = (ConvertFrom-Sddl 'D:(A;;RP;;;DA)').Entry[0].Key
        $other = (ConvertFrom-Sddl "D:$Other").Entry[0].Key

        $other | Should -Not -Be $base
    }

    It 'reads rights written as a number' {
        $number = (ConvertFrom-Sddl 'D:(A;;0x30;;;DA)').Entry[0].Key
        $codes = (ConvertFrom-Sddl 'D:(A;;RPWP;;;DA)').Entry[0].Key

        $number | Should -Be $codes
    }

    It 'leaves out the owner, the group and the SACL' {
        $result = ConvertFrom-Sddl 'O:BAG:BAD:(A;;RP;;;DA)S:(AU;SA;RP;;;WD)'

        @($result.Entry).Count | Should -Be 1
    }

    It 'gives an empty list for a DACL without entries' {
        @((ConvertFrom-Sddl 'D:').Entry).Count | Should -Be 0
    }

    It 'throws for <Name>' -ForEach @(
        @{ Name = 'an unknown right'; Sddl = 'D:(A;;ZZ;;;DA)' }
        @{ Name = 'an unknown trustee alias'; Sddl = 'D:(A;;RP;;;QQ)' }
        @{ Name = 'an entry type that is not an allow or deny'; Sddl = 'D:(AU;;RP;;;DA)' }
        @{ Name = 'a bad GUID'; Sddl = 'D:(OA;;RP;not-a-guid;;DA)' }
        @{ Name = 'an entry with too few fields'; Sddl = 'D:(A;;RP;;DA)' }
        @{ Name = 'an unclosed entry'; Sddl = 'D:(A;;RP;;;DA' }
        @{ Name = 'an unknown entry flag'; Sddl = 'D:(A;XX;RP;;;DA)' }
        @{ Name = 'no DACL'; Sddl = 'O:BAG:BA' }
        @{ Name = 'an empty string'; Sddl = '' }
    ) {
        { ConvertFrom-Sddl $Sddl } | Should -Throw
    }

    It 'reads the default descriptor of the class <Class>' -ForEach @(
        @{ Class = 'user'; Count = 24 }
        @{ Class = 'group'; Count = 7 }
        @{ Class = 'computer'; Count = 20 }
        @{ Class = 'groupPolicyContainer'; Count = 7 }
    ) {
        $sddl = InModuleScope Maester -Parameters @{ Class = $Class } {
            param($Class)
            (Get-MtAnssiAdSchemaDefaultDescriptor -SchemaVersion 56)[$Class]
        }

        @((ConvertFrom-Sddl $sddl).Entry).Count | Should -Be $Count
    }
}
