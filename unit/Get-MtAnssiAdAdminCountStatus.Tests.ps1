BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:dn = 'CN=a,CN=Users,DC=contoso,DC=com'

    function Get-Status {
        param(
            [AllowNull()] [object] $AdminCount = 1,
            [AllowNull()] [object] $Enabled = $true,
            [string] $Sid = 'S-1-5-21-1-2-3-1100',
            [switch] $Protected,
            [switch] $Doubt
        )
        $account = [PSCustomObject]@{
            AdminCount = $AdminCount; Enabled = $Enabled; DistinguishedName = $script:dn }
        InModuleScope Maester -Parameters @{
            Account = $account; Dn = $script:dn; Sid = $Sid; Protected = [bool]$Protected
            Doubt = [bool]$Doubt
        } {
            $exempt = [System.Collections.Generic.HashSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
            if ($Protected) { $null = $exempt.Add($Dn.ToUpperInvariant()) }
            $context = [pscustomobject]@{
                Exempt = $exempt; KrbtgtSid = 'S-1-5-21-1-2-3-502'; Doubt = $Doubt
                Index = @{ ByDn = @{ $Dn = [pscustomobject]@{ Sid = $Sid } } }
            }
            Get-MtAnssiAdAdminCountStatus -Account $Account -Context $context
        }
    }
}

Describe 'Get-MtAnssiAdAdminCountStatus' {
    It 'is Level1 for an enabled account with adminCount 1 that nothing protects' {
        Get-Status | Should -Be 'Level1'
    }

    It 'is Level3 for adminCount 0, protected, disabled or not' {
        Get-Status -AdminCount 0 -Protected -Enabled $false | Should -Be 'Level3'
    }

    It 'is Level3 for adminCount 0 under doubt and with an unknown enabled state' {
        Get-Status -AdminCount 0 -Doubt | Should -Be 'Level3'
        Get-Status -AdminCount 0 -Enabled $null | Should -Be 'Level3'
        Get-Status -AdminCount 0 -Enabled $null -Doubt | Should -Be 'Level3'
    }

    It 'is Exempt for a protected account' {
        Get-Status -Protected | Should -Be 'Exempt'
    }

    It 'is Exempt for the krbtgt account' {
        Get-Status -Sid 'S-1-5-21-1-2-3-502' | Should -Be 'Exempt'
    }

    It 'is Exempt for a disabled account' {
        Get-Status -Enabled $false | Should -Be 'Exempt'
    }

    It 'is Unassessed without a usable adminCount' {
        Get-Status -AdminCount $null | Should -Be 'Unassessed'
    }

    It 'is Unassessed when the enabled state was not read' {
        Get-Status -Enabled $null | Should -Be 'Unassessed'
    }

    It 'is Unassessed under doubt, but a protected account stays Exempt' {
        Get-Status -Doubt | Should -Be 'Unassessed'
        Get-Status -Doubt -Protected | Should -Be 'Exempt'
    }
}
