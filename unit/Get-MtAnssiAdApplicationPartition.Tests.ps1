BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:config = 'CN=Configuration,DC=contoso,DC=com'
    $script:schema = "CN=Schema,$script:config"

    # A crossRef as the pack's search returns it; a value of $null is left out.
    function Get-CrossRef {
        param([AllowNull()] [string] $Name, [AllowNull()] [object] $Flag, [string] $Cn = 'x')
        $attribute = @{}
        if ($Name) { $attribute['nCName'] = @($Name) }
        if ($null -ne $Flag) { $attribute['systemFlags'] = @([string]$Flag) }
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

        $result | Should -Be @('DC=ForestDnsZones,DC=contoso,DC=com',
            'DC=CustomDns,DC=contoso,DC=com')
    }

    It 'names a crossRef by its own DN when its <Name> was not returned' -ForEach @(
        @{ Name = 'nCName'; NcName = $null; Flag = 5 }
        @{ Name = 'systemFlags'; NcName = 'DC=App,DC=contoso,DC=com'; Flag = $null }
        @{ Name = 'systemFlags as a number'; NcName = 'DC=App,DC=contoso,DC=com'; Flag = 'x' }
    ) {
        $result = Get-Partition -CrossRef @(Get-CrossRef -Name $NcName -Flag $Flag -Cn 'Hidden')

        $result | Should -Be @("CN=Hidden,CN=Partitions,$script:config")
    }

    It 'returns nothing for no crossRef' {
        @(Get-Partition -CrossRef @()).Count | Should -Be 0
    }
}
