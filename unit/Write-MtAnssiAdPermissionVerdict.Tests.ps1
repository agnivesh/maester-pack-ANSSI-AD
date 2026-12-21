BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'; ModuleName = 'Maester'; Times = 1; Exactly = $true
    }

    function Get-Right {
        param([string] $Sid = $script:stranger, [int] $Level = 1, [string] $Name = 'thing')
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,DC=contoso,DC=com"; Name = $Name; DisplayName = ''
            Sid = $Sid; Control = 'GenericAll'; Level = $Level; IsInherited = $false
        }
    }

    function Get-Thing {
        param([string] $Name = 'thing', [AllowNull()] [string] $Problem)
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,DC=contoso,DC=com"; Name = $Name; Problem = $Problem
        }
    }

    function Write-Verdict {
        param(
            [object[]] $Finding = @(), [object[]] $Object = @(Get-Thing), [string[]] $Gap = @(),
            [string] $Doubt = '', [bool] $Uncertain, [bool] $AllowNone, [string] $Pass,
            [string] $MemberNote = 'Members read.', [string] $ReadNote = 'Things read.'
        )
        $context = [PSCustomObject]@{
            DoubtBySid = @{}; BroadNote = 'A broad group is nested.'
            Privileged = [PSCustomObject]@{ ReadNote = $MemberNote }; Evidence = $null
            Principal  = @(Get-FixtureObject -Name 'bob_1' -Rid '1500')
        }
        if ($Uncertain) {
            $Finding | Add-Member -NotePropertyName Uncertain -NotePropertyValue $true
        }
        foreach ($row in $Finding) { $context.DoubtBySid[$row.Sid] = $Doubt }
        $parameters = @{ Context = $context; Finding = $Finding; Object = $Object; Gap = $Gap
            AllowNone = $AllowNone; ReadNote = $ReadNote
            Text = @{ Scope = 'things'; Risk = 'They matter.'; Pass = $Pass } }
        InModuleScope Maester -Parameters $parameters {
            param($Context, $Finding, $Object, $Gap, $AllowNone, $ReadNote, $Text)
            Write-MtAnssiAdPermissionVerdict -Context $Context -Finding $Finding -Object $Object `
                -Gap $Gap -ReadNote $ReadNote -Grade 1, 2 `
                -AllowNone:$AllowNone -Text $Text
        }
    }
}

Describe 'Write-MtAnssiAdPermissionVerdict' {
    BeforeEach { Mock Add-MtTestResultDetail -ModuleName Maester { } }

    It 'passes when everything was read and nothing found' {
        Write-Verdict | Should -Be $true

        Should -Invoke @detail -ParameterFilter {
            $Severity -eq 'Critical' -and
            $Result -match ('No non-privileged principals hold dangerous permissions ' +
                'on the 1 things checked\.') -and
            $Result -match 'Things read\.' -and $Result -match 'Members read\.'
        }
    }

    It 'fails with a table, the risk and the severity of the worst right' {
        Write-Verdict -Finding @(Get-Right -Level 2) | Should -Be $false

        Should -Invoke @detail -ParameterFilter {
            $Severity -eq 'High' -and
            $Result -match '^\*\*1 non-privileged permission\(s\) found\*\* on things\.' -and
            $Result -match 'They matter\.' -and $Result -match '\| bob\\_1 \| GenericAll \|'
        }
    }

    It 'is skipped when nothing was found and <Name>' -ForEach @(
        @{ Name = 'an object was not read'; Like = '1 of 2 things could not be assessed*a\_b*Why*' }
        @{ Name = 'a caller gives a gap'; Like = '*Something else.*' }
    ) {
        $splat = switch -Wildcard ($Name) {
            'an object*' { @{ Object = @((Get-Thing), (Get-Thing -Name 'a_b' -Problem 'Why.')) } }
            'a caller*' { @{ Gap = @('Something else.') } }
        }

        Write-Verdict @splat | Should -BeNullOrEmpty

        Should -Invoke @detail -ParameterFilter {
            $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -like "*$Like*"
        }
    }

    It 'gives the note about the credential of Maester once, verdict: <Want>' -ForEach @(
        @{ Want = $true; Found = $false }, @{ Want = $false; Found = $true }
    ) {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = 'given' } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
        $credential = InModuleScope Maester {
            (Get-MtAnssiAdReadContext -State ([PSCustomObject]@{})).CredentialNote }
        $credential | Should -Match 'credential'

        Write-Verdict -Finding @(if ($Found) { Get-Right }) -ReadNote "Things read.$credential" `
            -MemberNote "Members read.$credential" | Should -Be $Want

        Should -Invoke @detail -ParameterFilter {
            [regex]::Matches($Result, 'uses the credential').Count -eq 1 -and
            $Result -match 'Things read\.' -and $Result -match 'Members read\.'
        }
    }

    It 'says in every result that a group of ordinary accounts is nested' {
        $null = Write-Verdict

        Should -Invoke @detail -ParameterFilter { $Result -match 'A broad group is nested\.' }
    }

    It 'lists up to 20 rights that may be legitimate, one of each trustee first, and the count' {
        $many = 1..25 | ForEach-Object { Get-Right -Name "n$_" }

        Write-Verdict -Finding ($many + (Get-Right -Sid 'S-1-5-21-7-8-9-1105' -Level 2)) `
            -Doubt 'Why not.' | Should -BeNullOrEmpty

        Should -Invoke @detail -ParameterFilter {
            $SkippedCustomReason -match '^26 rights .*may be legitimate' -and
            $SkippedCustomReason -match '\| S-1-5-21-7-8-9-1105 \| GenericAll \| High \|' -and
            $SkippedCustomReason -match 'Showing the first 20 of 26' -and
            $SkippedCustomReason -match '\| Why not\. \|'
        }
    }

    It 'is skipped when there is no object' {
        Write-Verdict -Object @() | Should -BeNullOrEmpty

        Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match 'No things' }
    }

    It 'passes without an object when the domain may have none' {
        Write-Verdict -Object @() -AllowNone $true | Should -Be $true

        Should -Invoke @detail -ParameterFilter { $Result -match 'on the 0 things checked\.' }
    }

    It 'passes with the words of the caller when it gives some' {
        Write-Verdict -Pass 'All is well.' | Should -Be $true

        Should -Invoke @detail -ParameterFilter {
            $Result -match '^All is well\. .*Things read\.' -and $Result -notmatch 'dangerous'
        }
    }

    It 'fails beside an object that was not read, and counts it' {
        $things = @((Get-Thing -Problem 'Why.'), (Get-Thing -Name 'b'))

        Write-Verdict -Finding @(Get-Right) -Object $things | Should -Be $false

        Should -Invoke @detail -ParameterFilter { $Result -match '1 of 2 things could not' }
    }

    It 'neither fails nor passes on a right that may be legitimate: <Name>' -ForEach @(
        @{ Name = 'the trustee may be privileged'; Splat = @{ Doubt = 'Why not.' } }
        @{ Name = 'the caller marks it'; Splat = @{ Uncertain = $true } }
    ) {
        Write-Verdict -Finding @(Get-Right) @Splat | Should -BeNullOrEmpty

        Should -Invoke @detail -ParameterFilter {
            $SkippedCustomReason -match '1 rights .*may be legitimate' -and
            $SkippedCustomReason -match '\| CN=thing \| bob\\_1 \| GenericAll \|'
        }
    }

    It 'fails for ordinary accounts even when the caller marks the right as uncertain' {
        Write-Verdict -Finding @(Get-Right -Sid 'S-1-5-21-7-8-9-513') -Uncertain $true |
            Should -Be $false
    }

    It 'fails for <Sid>, which is never a privileged principal, with an incomplete list' -ForEach @(
        @{ Sid = 'S-1-1-0' }, @{ Sid = 'S-1-5-11' }, @{ Sid = 'S-1-5-7' }, @{ Sid = 'S-1-5-32-545' }
        @{ Sid = 'S-1-5-32-554' }, @{ Sid = 'S-1-5-21-1-2-3-513' }, @{ Sid = 'S-1-5-21-7-8-9-515' }
    ) {
        $rights = @((Get-Right -Sid $Sid), (Get-Right -Name 'other'))

        Write-Verdict -Finding $rights -Doubt 'Why not.' | Should -Be $false

        Should -Invoke @detail -ParameterFilter {
            $Result -match '^\*\*1 non-privileged permission\(s\) found\*\*' -and
            $Result -match 'may be legitimate' -and
            $Result -match '\| CN=other \| bob\\_1 \| GenericAll \|'
        }
    }
}
