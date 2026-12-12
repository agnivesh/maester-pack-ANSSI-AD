BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:config = 'CN=Configuration,DC=contoso,DC=com'
    $script:schema = "CN=Schema,$script:config"

    # A crossRef as the pack's search returns it; a value of $null is left out.
    function Get-CrossRef {
        param([AllowNull()] [string] $Name, [AllowNull()] [object] $Flag, [string] $Cn = 'x',
            [AllowNull()] [string] $Enabled)
        $attribute = @{}
        if ($Name) { $attribute['nCName'] = @($Name) }
        if ($null -ne $Flag) { $attribute['systemFlags'] = @([string]$Flag) }
        if ($Enabled) { $attribute['Enabled'] = @($Enabled) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Cn,CN=Partitions,$script:config"
            Attribute         = $attribute
        }
    }

    function Get-Partition {
        param([object[]] $CrossRef)
        InModuleScope Maester -Parameters @{
            CrossRef = $CrossRef; Exclude = @($script:config, $script:schema)
        } {
            param($CrossRef, $Exclude)
            Get-MtAnssiAdApplicationPartition -CrossRef $CrossRef -Exclude $Exclude
        }
    }
}

Describe 'Get-MtAnssiAdApplicationPartition' {
    It 'keeps the naming contexts flagged NTDS and not domain, but not those excluded' {
        $result = Get-Partition -CrossRef @(
            Get-CrossRef -Name 'DC=contoso,DC=com' -Flag 3
            Get-CrossRef -Name $script:config -Flag 1
            Get-CrossRef -Name $script:schema -Flag 1
            Get-CrossRef -Name 'DC=ForestDnsZones,DC=contoso,DC=com' -Flag 5
            Get-CrossRef -Name 'DC=CustomDns,DC=contoso,DC=com' -Flag 5
            Get-CrossRef -Name 'DC=fabrikam,DC=net' -Flag 0
        )

        $result.Name | Should -Be @('DC=ForestDnsZones,DC=contoso,DC=com',
            'DC=CustomDns,DC=contoso,DC=com')
        $result.Unread.Count | Should -Be 0
    }

    It 'leaves out a disabled crossRef, readable or not' {
        $result = Get-Partition -CrossRef @(
            Get-CrossRef -Name 'DC=Planned,DC=contoso,DC=com' -Flag 5 -Enabled 'FALSE'
            Get-CrossRef -Name 'DC=Planned2,DC=contoso,DC=com' -Flag $null -Enabled 'FALSE'
            Get-CrossRef -Name 'DC=CustomDns,DC=contoso,DC=com' -Flag 5 -Enabled 'TRUE'
        )

        $result.Name | Should -Be @('DC=CustomDns,DC=contoso,DC=com')
        $result.Unread.Count | Should -Be 0
    }

    It 'lists a partition as untyped when its systemFlags is <Name>' -ForEach @(
        @{ Name = 'missing'; Flag = $null }
        @{ Name = 'not a number'; Flag = 'x' }
    ) {
        $result = Get-Partition -CrossRef @(
            Get-CrossRef -Name 'DC=fabrikam,DC=com' -Flag $Flag
            Get-CrossRef -Name $script:schema.ToUpperInvariant() -Flag $Flag
        )

        $result.Untyped | Should -Be @('DC=fabrikam,DC=com')
        $result.Name.Count | Should -Be 0
        $result.Unread.Count | Should -Be 0
    }

    It 'lists a crossRef as unread, by its own DN, when its nCName was not returned' {
        $result = Get-Partition -CrossRef @(Get-CrossRef -Name $null -Flag 5 -Cn 'Hidden')

        $result.Name.Count | Should -Be 0
        $result.Untyped.Count | Should -Be 0
        $result.Unread | Should -Be @("CN=Hidden,CN=Partitions,$script:config")
    }

    It 'returns nothing for no crossRef' {
        $result = Get-Partition -CrossRef @()

        $result.Name.Count | Should -Be 0
        $result.Unread.Count | Should -Be 0
    }
}
