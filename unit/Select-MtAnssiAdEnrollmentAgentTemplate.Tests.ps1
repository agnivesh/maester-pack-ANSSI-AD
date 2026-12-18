BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Select-Agent {
        param([string[]] $Usage = @())
        $item = [PSCustomObject]@{
            DistinguishedName = 'CN=T'; Name = 'T'; Problem = $null; Usage = $Usage
            NameFlag = 0; IsNameFlagRead = $true; ApprovalRequired = $false; Policy = @()
        }
        InModuleScope Maester -Parameters @{ Item = $item } {
            param($Item)
            @(Select-MtAnssiAdEnrollmentAgentTemplate -TemplateProfile @($Item))
        }
    }
}

Describe 'Select-MtAnssiAdEnrollmentAgentTemplate' {
    It 'keeps a template with the usage, among others, as read' {
        $result = Select-Agent -Usage @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.1')

        $result.Count | Should -Be 1
        $result[0].Unread | Should -BeFalse
    }

    It 'leaves out a template <Name>' -ForEach @(
        @{ Name = 'without usage'; Usage = @() }
        @{ Name = 'with another usage'; Usage = @('1.3.6.1.5.5.7.3.2', '2.5.29.37.0') }
        @{ Name = 'that also holds Any Purpose'
            Usage = @('1.3.6.1.4.1.311.20.2.1', '2.5.29.37.0') }
        @{ Name = 'that also holds Any Application Policy'
            Usage = @('1.3.6.1.4.1.311.20.2.1', '1.3.6.1.4.1.311.10.12.1') }
    ) {
        (Select-Agent -Usage $Usage).Count | Should -Be 0
    }
}
