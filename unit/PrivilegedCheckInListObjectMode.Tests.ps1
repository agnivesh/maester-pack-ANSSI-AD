BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    # Runs a check against a domain whose accounts have nothing to report, unless Uac gives alice a
    # flag. The searches of the single checks for values of the accounts give Row.
    function Invoke-ListCheck {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([string] $Id, [AllowNull()] [string] $Heuristics, [int] $Uac = 512 + 0x100000,
            [object[]] $Row = @(), [switch] $NoConfiguration)
        $file = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.$Id.ps1"
        Import-AnssiPackFile -Path $file
        $dc = Get-FixtureObject -Name 'DC1' -Rid '1001' -Extra @{
            PrimaryGroupId = 516; UserAccountControl = 532480 }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
        Use-PrivilegedAd -Computer @($dc) -User @(
            Get-FixtureObject -Name 'alice' -Rid '1100' -Extra @{ UserAccountControl = $Uac }
            Get-FixtureObject -Name 'Administrator' -Rid '500' -Extra @{
                UserAccountControl = 512 + 0x100000 }
        ) -Extra @{
            DomainControllers           = @([PSCustomObject]@{
                    ServerReference = $dc.DistinguishedName; IsReadOnly = $false })
            Forest                      = [PSCustomObject]@{ Domains = @('contoso.com') }
            FineGrainedPasswordPolicies = @()
            RootDSE                     = [PSCustomObject]@{
                ConfigurationNamingContext = 'CN=Configuration,DC=contoso,DC=com' }
            Configuration               = [PSCustomObject]@{ DsHeuristics = $Heuristics }
        }
        if ($NoConfiguration) { $script:fixtureState.Configuration = $null }
        $name = [regex]::Match((Get-Content -LiteralPath $file -Raw), 'function (\S+)').Groups[1]
        & (Get-Module -Name Maester) { param($Name) & $Name } $name.Value
    }

    # How often the one result of the check says each thing.
    function Assert-Said {
        param([int] $On, [int] $Unread)
        $script:want = @($On, $Unread)
        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $text = "$Result$SkippedCustomReason"
            [regex]::Matches($text, 'List Object mode is on').Count -eq $script:want[0] -and
            [regex]::Matches($text, 'dSHeuristics returned no value').Count -eq $script:want[1] -and
            ([regex]::Matches($text, 'contents the identity may not list').Count -eq 1 -or
            $text -match 'no read-only domain controller')
        }
    }
}

Describe 'The checks of privileged accounts in List Object mode' {
    BeforeEach { Initialize-PrivilegedTest }

    It '<Id> does not pass when the mode is on, and says so once' -ForEach @('008', '009', '015',
        '018', '021', '032', '034', '050', '051', '052', '062', '063', '073', '112' |
            ForEach-Object { @{ Id = $_ } }) {
        Invoke-ListCheck -Id $Id -Heuristics '001' | Should -Not -BeTrue

        Assert-Said -On 1 -Unread 0
        Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Categories -contains 'Configuration' }
    }

    It '<Id> does not pass when Maester did not return the configuration' -ForEach @('008', '009',
        '015', '018', '021', '032', '034', '050', '051', '052', '062', '063', '073', '112' |
            ForEach-Object { @{ Id = $_ } }) {
        Invoke-ListCheck -Id $Id -NoConfiguration | Should -Not -BeTrue

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $text = "$Result$SkippedCustomReason"
            [regex]::Matches($text, 'Maester did not return the configuration').Count -eq 1
        }
    }

    It '<Id> says once when dSHeuristics returned no value' -ForEach @('008', '009', '015',
        '018', '021', '032', '034', '050', '051', '052', '062', '063', '073', '112' |
            ForEach-Object { @{ Id = $_ } }) {
        $null = Invoke-ListCheck -Id $Id -Heuristics ''

        Assert-Said -On 0 -Unread 1
    }

    It '<Id> passes when the mode is "<Heuristics>"' -ForEach @(
        foreach ($id in '008', '009', '015', '018', '021', '032', '034', '052', '063', '112') {
            @{ Id = $id; Heuristics = '' }
            @{ Id = $id; Heuristics = '000' }
        }
    ) {
        Invoke-ListCheck -Id $Id -Heuristics $Heuristics | Should -Be $true

        Assert-Said -On 0 -Unread ([int](-not $Heuristics))
    }

    It '015 still fails for a finding when the mode is on' {
        Invoke-ListCheck -Id '015' -Heuristics '001' -Uac (512 + 0x10000) | Should -Be $false

        Assert-Said -On 1 -Unread 0
    }

    It '112 still fails for a finding when the mode is on' {
        Invoke-ListCheck -Id '112' -Heuristics '001' -Uac 512 | Should -Be $false

        Assert-Said -On 1 -Unread 0
    }

    It '<Id> still fails for a finding when the mode is on' -ForEach @(
        @{ Id = '008' }, @{ Id = '009' }) {
        $row = [PSCustomObject]@{
            DistinguishedName = 'CN=DC1,CN=Users,DC=contoso,DC=com'
            Attribute         = @{
                sAMAccountName                             = @('DC1$'); objectClass = @('user')
                'msDS-AllowedToDelegateTo'                 = @('krbtgt/CONTOSO.COM')
                'msDS-AllowedToActOnBehalfOfOtherIdentity' = @(
                    , [byte[]](1, 0, 4, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            }
        }

        Invoke-ListCheck -Id $Id -Heuristics '001' -Row $row | Should -Be $false

        Assert-Said -On 1 -Unread 0
    }

    It '<Id> says it once too when an account has a delegation to judge' -ForEach @(
        @{ Id = '008'; Heuristics = '001' }, @{ Id = '009'; Heuristics = '001' }
        @{ Id = '008'; Heuristics = '' }, @{ Id = '009'; Heuristics = '' }) {
        $row = [PSCustomObject]@{
            DistinguishedName = 'CN=app,DC=contoso,DC=com'
            Attribute         = @{
                sAMAccountName                             = @('app'); objectClass = @('user')
                'msDS-AllowedToDelegateTo'                 = @('cifs/app1.contoso.com')
                'msDS-AllowedToActOnBehalfOfOtherIdentity' = @(
                    , [byte[]](1, 0, 4, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            }
        }

        $verdict = Invoke-ListCheck -Id $Id -Heuristics $Heuristics -Row $row

        $verdict | Should -Be $(if (-not $Heuristics) { $true })
        Assert-Said -On ([int][bool]$Heuristics) -Unread ([int](-not $Heuristics))
    }
}
