BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Profile {
        param([hashtable] $Attribute = @{})
        $item = [PSCustomObject]@{
            DistinguishedName = 'CN=T,CN=Certificate Templates,CN=x'; Name = 'T'; Problem = $null
            Attribute         = $Attribute
        }
        InModuleScope Maester -Parameters @{ Item = $item } {
            param($Item)
            ConvertTo-MtAnssiAdTemplateProfile -Template @($Item)
        }
    }
}

Describe 'ConvertTo-MtAnssiAdTemplateProfile' {
    It 'joins the extended key usage and the application policy, without empty values' {
        $result = Get-Profile -Attribute @{
            pKIExtendedKeyUsage = @('1.1', ''); 'msPKI-Certificate-Application-Policy' = @('2.2') }

        $result.Usage | Should -Be @('1.1', '2.2')
    }

    It 'has an empty usage when neither attribute was returned' {
        (Get-Profile).Usage.Count | Should -Be 0
    }

    It 'tells a name flag that was not returned from one that is 0' {
        (Get-Profile).IsNameFlagRead | Should -BeFalse
        (Get-Profile -Attribute @{ 'msPKI-Certificate-Name-Flag' = @('0') }).IsNameFlagRead |
            Should -BeTrue
    }

    It 'reads the name flag as a number' {
        (Get-Profile -Attribute @{ 'msPKI-Certificate-Name-Flag' = @('65537') }).NameFlag |
            Should -Be 65537
    }

    It 'needs an approval for <Name>' -ForEach @(
        @{ Name = 'held requests'; Attribute = @{ 'msPKI-Enrollment-Flag' = @('2') }
            Expected = $true }
        @{ Name = 'an authorized signature'; Attribute = @{ 'msPKI-RA-Signature' = @('1') }
            Expected = $true }
        @{ Name = 'no value'; Attribute = @{}; Expected = $false }
        @{ Name = 'other flags'; Attribute = @{ 'msPKI-Enrollment-Flag' = @('32') }
            Expected = $false }
        @{ Name = 'no signature'; Attribute = @{ 'msPKI-RA-Signature' = @('0') }
            Expected = $false }
    ) {
        (Get-Profile -Attribute $Attribute).ApprovalRequired | Should -Be $Expected
    }

    It 'returns the issuance policies' {
        (Get-Profile -Attribute @{ 'msPKI-Certificate-Policy' = @('1.3.6') }).Policy |
            Should -Be @('1.3.6')
    }
}
