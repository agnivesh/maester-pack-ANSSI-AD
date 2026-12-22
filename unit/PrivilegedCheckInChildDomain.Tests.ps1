BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    # Runs a check against a child domain whose accounts have nothing to report. The searches of
    # the single checks for values of the accounts give no row.
    function Invoke-ChildCheck {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([string] $Id, [bool] $Rodc = $true, [switch] $NoUser,
            [object[]] $Row = @())
        $file = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.$Id.ps1"
        Import-AnssiPackFile -Path $file
        $computer = @(
            Get-FixtureObject -Name 'DC1' -Rid '1001' -Extra @{
                PrimaryGroupId = 516; UserAccountControl = 532480 }
            if ($Rodc) {
                Get-FixtureObject -Name 'RO1' -Rid '1002' -Extra @{
                    PrimaryGroupId = 521; UserAccountControl = 83890176 }
            })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
        $uac = @{ UserAccountControl = 512 + 0x100000 }
        Use-ChildAd -Privileged @{
            User     = @(
                (Get-FixtureObject -Name 'alice' -Rid '1100' -Extra $uac),
                (Get-FixtureObject -Name 'Administrator' -Rid '500' -Extra $uac))
            Computer = $computer
            Extra    = @{
                DomainControllers           = @([PSCustomObject]@{
                        ServerReference = $computer[0].DistinguishedName; IsReadOnly = $false })
                Forest                      = [PSCustomObject]@{ Domains = @('root.com', 'x') }
                FineGrainedPasswordPolicies = @()
            }
        }
        if ($NoUser) { $script:fixtureState.Users = @() }
        $name = [regex]::Match((Get-Content -LiteralPath $file -Raw), 'function (\S+)').Groups[1]
        & (Get-Module -Name Maester) { param($Name) & $Name } $name.Value
    }
}

Describe 'The checks of privileged accounts in a child domain' {
    BeforeEach { Initialize-PrivilegedTest }

    It '<Id> follows every member, and says that the administrators of the root are left out' `
        -ForEach @('008', '009', '015', '018', '021', '032', '034', '050', '051', '052', '062',
        '063', '073', '112' | ForEach-Object { @{ Id = $_ } }) {
        $null = Invoke-ChildCheck -Id $Id

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            "$Result$SkippedCustomReason" -match ('Enterprise Admins of the forest root domain ' +
                'root\\?\.com, who administer this domain too, were not checked here') -and
            "$Result$SkippedCustomReason" -notmatch 'could not be followed'
        }
    }

    It '<Id> passes when no account has anything to report' -ForEach @(
        '008', '009', '015', '018', '021', '032', '034', '063', '112' |
            ForEach-Object { @{ Id = $_ } }) {
        Invoke-ChildCheck -Id $Id | Should -Be $true
    }

    It '<Id> names the limit once when the privileged accounts cannot be listed' -ForEach @(
        '008', '009', '015', '018', '021', '032', '034', '050', '051', '052', '062', '063',
        '073', '112' | ForEach-Object { @{ Id = $_ } }) {
        $null = Invoke-ChildCheck -Id $Id -NoUser

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            [regex]::Matches("$Result$SkippedCustomReason", 'were not checked here').Count -eq 1
        }
    }

    It '<Id> names it once too when an account has a delegation to judge' -ForEach @(
        @{ Id = '008' }, @{ Id = '009' }) {
        $row = [PSCustomObject]@{
            DistinguishedName = 'CN=app,DC=contoso,DC=com'
            Attribute         = @{
                sAMAccountName                             = @('app'); objectClass = @('user')
                'msDS-AllowedToDelegateTo'                 = @('cifs/app1.contoso.com')
                'msDS-AllowedToActOnBehalfOfOtherIdentity' = @(, [byte[]](1, 0, 4, 128))
            }
        }

        Invoke-ChildCheck -Id $Id -NoUser -Row $row | Should -BeNullOrEmpty

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $SkippedCustomReason -match 'were not assessed' -and
            [regex]::Matches($SkippedCustomReason, 'were not checked here').Count -eq 1
        }
    }

    It '052 names the limit when the read-only domain controllers cannot be read' {
        Mock Read-MtAnssiAdRodcList -ModuleName Maester -MockWith {
            [PSCustomObject]@{ Reason = 'Down.' } }

        Invoke-ChildCheck -Id '052' | Should -BeNullOrEmpty

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $SkippedCustomReason -match 'were not checked here.*Down' }
    }

    It '052 names the limit also when the domain has no read-only domain controller' {
        Invoke-ChildCheck -Id '052' -Rodc $false | Should -Be $true

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Result -match 'no read-only.*were not checked here' }
    }
}
