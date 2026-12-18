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

    It 'reads the flags and the SACL after a DACL without entries' -ForEach @(
        @{ Sddl = 'D:PS:(AU;SA;RP;;;WD)'; Flag = @('P') }
        @{ Sddl = 'D:AIS:(AU;SA;RP;;;WD)'; Flag = @('AI') }
        @{ Sddl = 'D:S:(AU;SA;RP;;;WD)'; Flag = @() }
    ) {
        $result = ConvertFrom-Sddl $Sddl

        @($result.Flag) | Should -Be $Flag
        @($result.Entry).Count | Should -Be 0
    }

    It 'reads the protection flags in lower case' {
        (ConvertFrom-Sddl 'D:pai(A;;GA;;;SY)').Flag | Should -Be @('AI', 'P')
    }

    It 'gives the same key for a GUID written <Form>' -ForEach @(
        @{ Form = 'with braces'; Guid = '{ab721a53-1e2f-11d0-9819-00aa0040529b}' }
        @{ Form = 'without dashes'; Guid = 'ab721a531e2f11d0981900aa0040529b' }
        @{ Form = 'in upper case'; Guid = 'AB721A53-1E2F-11D0-9819-00AA0040529B' }
    ) {
        $plain = (ConvertFrom-Sddl 'D:(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)').Entry[0]
        $other = (ConvertFrom-Sddl "D:(OA;;CR;$Guid;;WD)").Entry[0]

        $other.Key | Should -Be $plain.Key
    }

    It 'gives the same key for an alias and the SID that it stands for' -ForEach @(
        @{ Alias = 'OW'; Sid = 'S-1-3-4' }
        @{ Alias = 'WR'; Sid = 'S-1-5-33' }
        @{ Alias = 'ER'; Sid = 'S-1-5-32-573' }
        @{ Alias = 'CY'; Sid = 'S-1-5-32-569' }
        @{ Alias = 'CD'; Sid = 'S-1-5-32-574' }
        @{ Alias = 'RA'; Sid = 'S-1-5-32-575' }
        @{ Alias = 'ES'; Sid = 'S-1-5-32-576' }
        @{ Alias = 'MS'; Sid = 'S-1-5-32-577' }
        @{ Alias = 'HA'; Sid = 'S-1-5-32-578' }
        @{ Alias = 'AA'; Sid = 'S-1-5-32-579' }
        @{ Alias = 'IS'; Sid = 'S-1-5-32-568' }
        @{ Alias = 'SU'; Sid = 'S-1-5-6' }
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

    It 'reads a number with the high bit set, such as 0x80000000, like the code GR' {
        $number = (ConvertFrom-Sddl 'D:(A;;0x80000000;;;DA)').Entry[0].Key
        $code = (ConvertFrom-Sddl 'D:(A;;GR;;;DA)').Entry[0].Key

        $number | Should -Be $code
    }

    It 'says that the rights are not known for a number that is too large' {
        { ConvertFrom-Sddl 'D:(A;;0x1FFFFFFFF;;;DA)' } | Should -Throw '*rights*not known*'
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
