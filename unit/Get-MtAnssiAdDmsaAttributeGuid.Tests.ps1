BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-AttributeRow {
        param([string] $Name, [string] $Guid)
        [PSCustomObject]@{
            DistinguishedName = 'CN=x'
            Attribute         = @{
                lDAPDisplayName = @($Name); schemaIDGUID = @(, ([guid]$Guid).ToByteArray())
            }
        }
    }

    function Get-Attribute {
        param([object[]] $Row)
        InModuleScope Maester -Parameters @{ Row = $Row } {
            param($Row)
            Get-MtAnssiAdDmsaAttributeGuid -Row $Row
        }
    }
}

Describe 'Get-MtAnssiAdDmsaAttributeGuid' {
    It 'returns both GUIDs and no gap' {
        $result = Get-Attribute -Row @(
            Get-AttributeRow -Name 'msDS-ManagedAccountPrecededByLink' `
                -Guid '11111111-1111-1111-1111-111111111111'
            Get-AttributeRow -Name 'msDS-DelegatedMSAState' `
                -Guid '22222222-2222-2222-2222-222222222222')

        $result.LinkGuid | Should -Be '11111111-1111-1111-1111-111111111111'
        $result.StateGuid | Should -Be '22222222-2222-2222-2222-222222222222'
        $result.Gap.Count | Should -Be 0
    }

    It 'names each attribute that the schema does not hold' {
        $result = Get-Attribute -Row @()

        $result.Gap.Count | Should -Be 2
        $result.Gap[1] | Should -Match 'msDS-DelegatedMSAState was not found'
    }
}
