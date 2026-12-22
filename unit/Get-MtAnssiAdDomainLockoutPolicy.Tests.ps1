BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:ctx = [PSCustomObject]@{
        SafeIdentity   = 'CONTOSO\\scanner'
        Server         = 'dc1.contoso.com'
        TlsMode        = 'Ldaps'
        CredentialNote = ''
    }
}

Describe 'ConvertTo-MtAnssiAdLockoutIntervalText' {
    It 'formats <Label> as <Expected>' -ForEach @(
        @{ Label = '30 minutes'; Value = @('-18000000000'); Expected = '30 minutes' }
        @{ Label = '15 minutes'; Value = @('-9000000000'); Expected = '15 minutes' }
        @{ Label = '30 seconds'; Value = @('-300000000'); Expected = '00:00:30' }
        @{ Label = 'zero'; Value = @('0'); Expected = 'Not read' }
        @{ Label = 'null'; Value = $null; Expected = 'Not read' }
        @{ Label = 'empty'; Value = @(); Expected = 'Not read' }
        @{ Label = 'non-numeric'; Value = @('abc'); Expected = 'Not read' }
        @{ Label = 'positive'; Value = @('1000'); Expected = 'Not read' }
        @{ Label = 'Int64 MinValue'; Value = @([long]::MinValue.ToString()); Expected = 'Not read' }
        @{ Label = 'gt Int32 max minutes'; Value = @('-1288490188800000000')
            Expected = '2147483648 minutes' }
        @{ Label = 'multi-valued'; Value = @('-18000000000', '-1'); Expected = 'Not read' }
    ) {
        $result = InModuleScope Maester -Parameters @{ Value = $Value } {
            ConvertTo-MtAnssiAdLockoutIntervalText -Value $Value
        }
        $result | Should -Be $Expected
    }

    It 'formats <Label> with -IsDuration as <Expected>' -ForEach @(
        @{ Label = 'Int64 MinValue'; Value = @([long]::MinValue.ToString())
            Expected = 'Manual unlock' }
        @{ Label = 'zero'; Value = @('0'); Expected = 'Manual unlock' }
        @{ Label = '30 minutes'; Value = @('-18000000000'); Expected = '30 minutes' }
        @{ Label = 'positive'; Value = @('1000'); Expected = 'Not read' }
    ) {
        $result = InModuleScope Maester -Parameters @{ Value = $Value } {
            ConvertTo-MtAnssiAdLockoutIntervalText -Value $Value -IsDuration
        }
        $result | Should -Be $Expected
    }
}

Describe 'Get-MtAnssiAdDomainLockoutPolicy' {
    It 'returns compliant at boundary values (5 and 15)' {
        $row = @([PSCustomObject]@{
                Attribute = @{
                    lockoutThreshold         = @('5')
                    minPwdLength             = @('15')
                    lockoutDuration          = @('-18000000000')
                    lockOutObservationWindow = @('-18000000000')
                }
            })
        $res = InModuleScope Maester -Parameters @{ Row = $row; Ctx = $script:ctx } {
            Get-MtAnssiAdDomainLockoutPolicy -Row $Row -Context $Ctx
        }
        $res.Reason | Should -BeNullOrEmpty
        $res.IsCompliant | Should -BeTrue
        $res.LockoutThreshold | Should -Be 5
        $res.MinPwdLength | Should -Be 15
        $res.LockoutDuration | Should -Be '30 minutes'
        $res.ObservationWindow | Should -Be '30 minutes'
        $res.Weakness.Count | Should -Be 0
    }

    It 'returns two weaknesses for AD defaults (0 and 7)' {
        $row = @([PSCustomObject]@{
                Attribute = @{
                    lockoutThreshold = @('0')
                    minPwdLength     = @('7')
                }
            })
        $res = InModuleScope Maester -Parameters @{ Row = $row; Ctx = $script:ctx } {
            Get-MtAnssiAdDomainLockoutPolicy -Row $Row -Context $Ctx
        }
        $res.Reason | Should -BeNullOrEmpty
        $res.IsCompliant | Should -BeFalse
        $res.Weakness.Count | Should -Be 2
        $res.LockoutDuration | Should -Be 'Not read'
        $res.ObservationWindow | Should -Be 'Not read'
    }

    It 'maps Int64.MinValue duration to Manual unlock and 0 window to Not read' {
        $row = @([PSCustomObject]@{
                Attribute = @{
                    lockoutThreshold         = @('5')
                    minPwdLength             = @('15')
                    lockoutDuration          = @([long]::MinValue.ToString())
                    lockOutObservationWindow = @('0')
                }
            })
        $res = InModuleScope Maester -Parameters @{ Row = $row; Ctx = $script:ctx } {
            Get-MtAnssiAdDomainLockoutPolicy -Row $Row -Context $Ctx
        }
        $res.IsCompliant | Should -BeTrue
        $res.LockoutDuration | Should -Be 'Manual unlock'
        $res.ObservationWindow | Should -Be 'Not read'
    }

    It 'respects custom MaxThreshold and MinLength parameters' {
        $row = @([PSCustomObject]@{
                Attribute = @{
                    lockoutThreshold = @('6')
                    minPwdLength     = @('12')
                }
            })
        $res = InModuleScope Maester -Parameters @{ Row = $row; Ctx = $script:ctx } {
            Get-MtAnssiAdDomainLockoutPolicy -Row $Row -Context $Ctx `
                -MaxThreshold 6 -MinLength 12
        }
        $res.IsCompliant | Should -BeTrue
    }

    It 'skips when <Label>' -ForEach @(
        @{ Label = 'row is null'; Row = $null }
        @{ Label = 'row is empty'; Row = @() }
        @{ Label = 'two rows returned'; Row = @(
                [PSCustomObject]@{ Attribute = @{ lockoutThreshold = @('5') } }
                [PSCustomObject]@{ Attribute = @{ lockoutThreshold = @('5') } }
            ) }
    ) {
        $res = InModuleScope Maester -Parameters @{ Row = $Row; Ctx = $script:ctx } {
            Get-MtAnssiAdDomainLockoutPolicy -Row $Row -Context $Ctx
        }
        $res.Reason | Should -Match 'CONTOSO\\\\scanner'
    }

    It 'skips when <Attr> is <Label>' -ForEach @(
        @{ Attr = 'lockoutThreshold'; Label = 'missing'; Val = $null }
        @{ Attr = 'lockoutThreshold'; Label = 'non-numeric'; Val = @('bad') }
        @{ Attr = 'lockoutThreshold'; Label = 'multi-valued'; Val = @('3', '5') }
        @{ Attr = 'minPwdLength'; Label = 'missing'; Val = $null }
        @{ Attr = 'minPwdLength'; Label = 'empty'; Val = @() }
        @{ Attr = 'minPwdLength'; Label = 'multi-valued'; Val = @('14', '15') }
    ) {
        $attrs = @{ lockoutThreshold = @('5'); minPwdLength = @('15') }
        if ($null -eq $Val) { $attrs.Remove($Attr) } else { $attrs[$Attr] = $Val }
        $row = @([PSCustomObject]@{ Attribute = $attrs })
        $res = InModuleScope Maester -Parameters @{ Row = $row; Ctx = $script:ctx } {
            Get-MtAnssiAdDomainLockoutPolicy -Row $Row -Context $Ctx
        }
        $res.Reason | Should -Match $Attr
    }
}
