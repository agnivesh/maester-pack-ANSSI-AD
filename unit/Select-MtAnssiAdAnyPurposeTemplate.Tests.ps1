BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Select-Any {
        param([string[]] $Usage = @(), [bool] $IsRead = $true, [int64] $Flag = 0)
        $item = [PSCustomObject]@{
            DistinguishedName = 'CN=T'; Name = 'T'; Problem = $null; Usage = $Usage
            NameFlag = $Flag; IsNameFlagRead = $IsRead; ApprovalRequired = $false; Policy = @()
        }
        InModuleScope Maester -Parameters @{ Item = $item } {
            param($Item)
            @(Select-MtAnssiAdAnyPurposeTemplate -TemplateProfile @($Item))
        }
    }
}

Describe 'Select-MtAnssiAdAnyPurposeTemplate' {
    It 'keeps a template <Name>' -ForEach @(
        @{ Name = 'without usage'; Usage = @() }
        @{ Name = 'with Any Purpose'; Usage = @('1.3.6.1.5.5.7.3.2', '2.5.29.37.0') }
        @{ Name = 'with Any Application Policy'
            Usage = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.10.12.1') }
    ) {
        (Select-Any -Usage $Usage).Count | Should -Be 1
    }

    It 'leaves out a template with a precise usage' {
        (Select-Any -Usage @('1.3.6.1.5.5.7.3.2')).Count | Should -Be 0
    }

    It 'leaves out a template whose requester names the <Name>' -ForEach @(
        @{ Name = 'subject'; Flag = 1 }
        @{ Name = 'subject, in a negative flag'; Flag = -1509949439 }
        @{ Name = 'alternative name'; Flag = 0x10000 }
    ) {
        (Select-Any -Flag $Flag).Count | Should -Be 0
    }

    It 'keeps a template whose name flags were not returned, as unread' {
        $result = Select-Any -IsRead $false

        $result.Count | Should -Be 1
        $result[0].Unread | Should -BeTrue
    }

    It 'keeps a template that does not name the certificate, as read' {
        (Select-Any -Flag 0x20)[0].Unread | Should -BeFalse
    }
}
