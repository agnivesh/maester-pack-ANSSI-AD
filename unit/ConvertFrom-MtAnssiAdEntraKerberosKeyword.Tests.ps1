BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    $script:domainSid = 'S-1-5-21-111-222-333'

    function Read-Keyword {
        param([AllowNull()] [string[]] $Keyword)
        InModuleScope Maester -Parameters @{ Keyword = $Keyword; Sid = $script:domainSid } {
            ConvertFrom-MtAnssiAdEntraKerberosKeyword -Keyword $Keyword -DomainSid $Sid
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdEntraKerberosKeyword' {
    It 'returns the account SID of a JSON value' {
        $json = '{"Id":"x","ComputerAccountSid":"S-1-5-21-111-222-333-1105","KeyVersion":3}'

        Read-Keyword -Keyword $json | Should -Be 'S-1-5-21-111-222-333-1105'
    }

    It 'finds the field among several values and ignores values that are not JSON' {
        $values = @('not json', '{"ComputerAccountSid":"S-1-5-21-111-222-333-1105"}', '{broken')

        Read-Keyword -Keyword $values | Should -Be 'S-1-5-21-111-222-333-1105'
    }

    It 'accepts the same SID in two values' {
        $json = '{"ComputerAccountSid":"S-1-5-21-111-222-333-1105"}'

        Read-Keyword -Keyword $json, $json.ToLower().Replace('s-1-5', 'S-1-5') |
            Should -Be 'S-1-5-21-111-222-333-1105'
    }

    It '<Name>' -ForEach @(
        @{ Name = 'refuses no value'; Keyword = $null }
        @{ Name = 'refuses an empty list'; Keyword = @() }
        @{ Name = 'refuses empty text'; Keyword = @('') }
        @{ Name = 'refuses whitespace'; Keyword = @('   ') }
        @{ Name = 'refuses JSON null'; Keyword = @('null') }
        @{ Name = 'refuses text that is not JSON'; Keyword = @('ComputerAccountSid S-1-5-21') }
        @{ Name = 'refuses a JSON array'; Keyword = @('[1,2]') }
        @{ Name = 'refuses a JSON array of objects'
            Keyword = @('[{"ComputerAccountSid":"S-1-5-21-111-222-333-1105"}]')
        }
        @{ Name = 'refuses a JSON number'; Keyword = @('123') }
        @{ Name = 'refuses a JSON string'; Keyword = @('"S-1-5-21-111-222-333-1105"') }
        @{ Name = 'refuses a missing field'; Keyword = @('{"Id":"x"}') }
        @{ Name = 'refuses a SID of another domain'
            Keyword = @('{"ComputerAccountSid":"S-1-5-21-9-9-9-1105"}')
        }
        @{ Name = 'refuses a domain SID without a RID'
            Keyword = @('{"ComputerAccountSid":"S-1-5-21-111-222-333"}')
        }
        @{ Name = 'refuses a SID with a prefix of the domain SID only'
            Keyword = @('{"ComputerAccountSid":"S-1-5-21-111-222-3334-1105"}')
        }
        @{ Name = 'refuses a SID that is not text'
            Keyword = @('{"ComputerAccountSid":1105}')
        }
        @{ Name = 'refuses a SID with a trailing part'
            Keyword = @('{"ComputerAccountSid":"S-1-5-21-111-222-333-1105x"}')
        }
        @{ Name = 'refuses two different SIDs'
            Keyword = @('{"ComputerAccountSid":"S-1-5-21-111-222-333-1105"}',
                '{"ComputerAccountSid":"S-1-5-21-111-222-333-1106"}')
        }
    ) {
        Read-Keyword -Keyword $Keyword | Should -BeNullOrEmpty
    }
}
