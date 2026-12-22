BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.058.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdObjectOwner {
        InModuleScope Maester { Test-MtAnssiAdObjectOwner }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    # An object as the search returns it: its owner, its age in days and its own SID.
    function Get-ObjectRow {
        param(
            [string] $Name,
            [AllowNull()] [string] $Owner = 'S-1-5-21-1-2-3-512',
            [int] $Age = 30,
            [string] $Sid = '',
            [AllowNull()] [string[]] $Class = @('top', 'person', 'user'),
            [string] $Dn = "CN=$Name,DC=contoso,DC=com"
        )
        $attribute = @{
            name        = @($Name)
            whenCreated = @(
                (Get-Date).ToUniversalTime().AddDays(-$Age).ToString('yyyyMMddHHmmss.0Z'))
        }
        if ($Class) { $attribute['objectClass'] = $Class }
        if ($Owner) {
            $attribute['nTSecurityDescriptor'] = @(, (ConvertTo-BinaryDescriptor -Owner $Owner))
        }
        if ($Sid) { $attribute['objectSid'] = @(, (ConvertTo-BinarySid -Sid $Sid)) }
        [PSCustomObject]@{
            DistinguishedName = $Dn; Attribute = $attribute
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [object[]] $Row = @(Get-ObjectRow -Name 'alice'),
            [object] $DomainSid = 'S-1-5-21-1-2-3',
            [string] $Forest = 'contoso.com',
            [object[]] $Trust = @(),
            [string] $DsHeuristics = '0',
            [object] $RootDse,
            [switch] $NoConfiguration
        )
        $state = [PSCustomObject]@{
            Configuration    = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            Domain           = [PSCustomObject]@{
                DomainSID = [PSCustomObject]@{ Value = $DomainSid }
                DnsRoot   = 'contoso.com'; Forest = $Forest
            }
            Trusts           = $Trust
            RootDSE          = $RootDse
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
                DefaultNamingContext = 'DC=contoso,DC=com'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdObjectOwner' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'List Object mode' {
        It '<Verb> when the mode is on, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Owner = 'S-1-5-18'; Expected = $null }
            @{ Verb = 'fails'; Owner = 'S-1-5-21-1-2-3-1105'; Expected = $false }
        ) {
            Use-Ad -Row @(Get-ObjectRow -Name 'a' -Owner $Owner) -DsHeuristics '001'

            Test-MtAnssiAdObjectOwner | Should -Be $Expected
            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Ad -DsHeuristics ''

            Test-MtAnssiAdObjectOwner | Should -Be $true
            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'List Object mode' }
        }

        It 'reads the mode, and does not mention it when it is off' {
            Use-Ad

            Test-MtAnssiAdObjectOwner | Should -Be $true
            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch 'dSHeuristics' -and
                $Result -match 'contents the identity may not list go unnoticed' }
            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $Categories -contains 'Configuration' }
        }
    }

    Context 'verdict' {
        It 'passes when every object is owned by an expected owner' {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'a'
                Get-ObjectRow -Name 'b' -Owner 'S-1-5-32-544'
                Get-ObjectRow -Name 'c' -Owner 'S-1-5-18'
                Get-ObjectRow -Name 'd' -Owner 'S-1-5-21-1-2-3-519'
            )

            Test-MtAnssiAdObjectOwner | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'in a child domain, accepts Enterprise Admins of the forest root domain only' {
            $trust = [PSCustomObject]@{
                TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = 'S-1-5-21-7-8-9'
            }
            Use-Ad -Forest 'root.com' -Trust @($trust) -Row @(
                Get-ObjectRow -Name 'good' -Owner 'S-1-5-21-7-8-9-519'
                Get-ObjectRow -Name 'bad' -Owner 'S-1-5-21-9-9-9-519'
            )

            Test-MtAnssiAdObjectOwner | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match '\| S-1-5-21-9-9-9-519 \| 1 \| bad \|' -and
                $Result -notmatch 'good'
            }
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Trusts'
            }
        }

        It 'knows Enterprise Admins of the root in a domain deeper in the forest' {
            Use-Ad -Forest 'root.com' -RootDse ([PSCustomObject]@{
                    RootDomainNamingContext    = 'DC=root,DC=com'
                    ConfigurationNamingContext = 'CN=Configuration,DC=root,DC=com' }) -Row @(
                Get-ObjectRow -Name 'good' -Owner 'S-1-5-21-7-8-9-519'
                Get-ObjectRow -Name 'bad' -Owner 'S-1-5-21-9-9-9-519'
            )
            Mock Search-MtAnssiAdDnReference -ModuleName Maester -MockWith {
                [PSCustomObject]@{ DistinguishedName = 'CN=ROOT'; Reference = @([PSCustomObject]@{
                            DistinguishedName = 'DC=root,DC=com'; Sid = 'S-1-5-21-7-8-9' }) }
            }

            Test-MtAnssiAdObjectOwner | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match '\| S-1-5-21-9-9-9-519 \| 1 \| bad \|' -and
                $Result -notmatch 'good|not assessed'
            }
        }

        It 'passes without the SID of the forest root domain when no owner needs it' {
            Use-Ad -Forest 'root.com'

            Test-MtAnssiAdObjectOwner | Should -Be $true
        }

        It 'fails for an object owned by an ordinary account, and names the owner' {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'alice' -Owner 'S-1-5-21-1-2-3-1105'
                Get-ObjectRow -Name 'helpdesk' -Sid 'S-1-5-21-1-2-3-1105'
            )

            Test-MtAnssiAdObjectOwner | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match
                '\| helpdesk \| S-1-5-21-1-2-3-1105 \| 1 \| alice \|'
            }
        }

        It 'passes for an object created in the last 7 days' {
            Use-Ad -Row @(Get-ObjectRow -Name 'new' -Owner 'S-1-5-21-1-2-3-1105' -Age 2)

            Test-MtAnssiAdObjectOwner | Should -Be $true
        }

        It 'passes when only an object created in the last 7 days hides its owner' {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'alice'
                Get-ObjectRow -Name 'new' -Owner $null -Age 2
            )

            Test-MtAnssiAdObjectOwner | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'not assessed' }
        }

        It 'fails and gives the objects not assessed when it finds one anyway' {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'alice' -Owner 'S-1-5-21-1-2-3-1105'
                Get-ObjectRow -Name 'hidden' -Owner $null
            )

            Test-MtAnssiAdObjectOwner | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'owner could not be read or judged were not assessed: 1\.'
            }
        }
    }

    Context 'an object that hides its class' {
        BeforeAll {
            $script:stranger = 'S-1-5-21-1-2-3-1105'
            $script:guid = '{0C2F1E6A-3B0E-4C53-8E5C-0F2B5C6D7E8F}'
        }

        It 'is not assessed when <Name>: the test is skipped with the number' -ForEach @(
            @{ Name = 'it is below an ordinary container'; Owner = 'S-1-5-21-1-2-3-1105'
                Dn = 'CN=hidden,OU=Staff,DC=contoso,DC=com' }
            @{ Name = 'its owner is hidden too'; Owner = $null
                Dn = 'CN=hidden,OU=Staff,DC=contoso,DC=com' }
            @{ Name = 'it is where GPOs are'; Owner = 'S-1-5-21-1-2-3-1105'
                Dn = 'CN={A},CN=Policies,CN=System,DC=contoso,DC=com' }
            @{ Name = 'it is below a computer, like a gMSA can be'; Owner = 'S-1-5-21-1-2-3-1105'
                Dn = 'CN=gmsa,CN=pc1,DC=contoso,DC=com' }
            @{ Name = 'its name only looks like one below CN=System'; Owner = 'S-1-5-21-1-2-3-1105'
                Dn = 'CN=a\,CN=System,DC=contoso,DC=com' }
            @{ Name = 'it is below a GPO'; Owner = 'S-1-5-21-1-2-3-1105'
                Dn = 'CN=User,CN={A},CN=Policies,CN=System,DC=contoso,DC=com' }
            @{ Name = 'it has a SID, whatever its name says'; Owner = 'S-1-5-21-1-2-3-1105'
                Sid = 'S-1-5-21-1-2-3-1300'
                Dn = 'CN=g{0C2F1E6A-3B0E-4C53-8E5C-0F2B5C6D7E8F},CN=pc1,DC=contoso,DC=com' }
        ) {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'pc1' -Class @('top', 'person', 'user', 'computer')
                Get-ObjectRow -Name 'hidden' -Dn $Dn -Owner $Owner -Class $null `
                    -Sid ([string]$Sid)
            )

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'not assessed: 1\. Of these, 1 hide their class'
            }
        }

        It 'is skipped when the class of no object was read, even with expected owners' {
            Use-Ad -Row @(Get-ObjectRow -Name 'a' -Class $null)

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'found no user'
            }
        }

        It 'does not change the verdict when <Name>' -ForEach @(
            @{ Name = 'its owner is expected'; Owner = 'S-1-5-21-1-2-3-512'
                Dn = 'CN=hidden,OU=Staff,DC=contoso,DC=com' }
            @{ Name = 'it is a secret of the system container'; Owner = $null
                Dn = 'CN=BCKUPKEY_P Secret,CN=System,DC=contoso,DC=com' }
            @{ Name = 'it is the quota container'; Owner = $null
                Dn = 'CN=NTDS Quotas,DC=contoso,DC=com' }
            @{ Name = 'it is the container of key credentials'; Owner = $null
                Dn = 'CN=Keys,DC=contoso,DC=com' }
            @{ Name = 'it is below the TPM container'; Owner = 'S-1-5-21-1-2-3-1105'
                Dn = 'CN=t,CN=TPM Devices,DC=contoso,DC=com' }
            @{ Name = 'it is the BitLocker data of a computer'; Owner = $null
                Dn = 'CN=2025-01-02T03:04:05-00:00{0C2F1E6A-3B0E-4C53-8E5C-0F2B5C6D7E8F},' +
                'CN=pc1,DC=contoso,DC=com' }
        ) {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'pc1' -Class @('top', 'person', 'user', 'computer')
                Get-ObjectRow -Name 'hidden' -Dn $Dn -Owner $Owner -Class $null
            )

            Test-MtAnssiAdObjectOwner | Should -Be $true

            $leftOut = $Name -ne 'its owner is expected'
            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch 'not assessed' -and
                ($Result -match 'Left out: 1 objects that hide their class') -eq $leftOut
            }
        }

        It 'is skipped for an object without a class <Name>' -ForEach @(
            @{ Name = 'below the container of key credentials'
                Dn = 'CN=hidden,CN=Keys,DC=contoso,DC=com' }
            @{ Name = 'named like that container, elsewhere'
                Dn = 'CN=Keys,OU=Staff,DC=contoso,DC=com' }
        ) {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'pc1' -Class @('top', 'person', 'user', 'computer')
                Get-ObjectRow -Name 'hidden' -Dn $Dn -Owner $null -Class $null
            )

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match '1 hide their class'
            }
        }

        It 'states how many objects were left out when the test <Verdict>' -ForEach @(
            @{ Verdict = 'fails'; Expected = $false }, @{ Verdict = 'is skipped'; Expected = $null }
            @{ Verdict = 'finds no class'; Expected = $null }
        ) {
            $stamp = 'CN=2025-01-02T03:04:05\+01:00{0C2F1E6A-3B0E-4C53-8E5C-0F2B5C6D7E8F}'
            $pc = Get-ObjectRow -Name 'pc1' -Class @('top', 'person', 'user', 'computer')
            $rows = @($pc) + @(foreach ($child in $stamp, $stamp.Replace('2025', '2024')) {
                    Get-ObjectRow -Name 'k' -Owner $null -Class $null `
                        -Dn "$child,$($pc.DistinguishedName)"
                }) + @(Get-ObjectRow -Name 's' -Owner $script:stranger -Class $null `
                    -Dn 'CN=s,CN=System,DC=contoso,DC=com')
            if ($Verdict -eq 'fails') { $rows += Get-ObjectRow -Name 'b' -Owner $script:stranger }
            if ($Verdict -eq 'is skipped') { $rows += Get-ObjectRow -Name 'b' -Owner $null }
            if ($Verdict -eq 'finds no class') { $pc.Attribute['objectClass'] = @('computer') }
            Use-Ad -Row $rows

            Test-MtAnssiAdObjectOwner | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('Left out: 3 objects that hide their ' +
                    'class.*CN=System.*BitLocker.*no proof')
            }
        }

        It '<Verdict> for BitLocker-like data whose owner was read: <Owner>' -ForEach @(
            @{ Verdict = 'is skipped'; Owner = 'S-1-5-21-1-2-3-1105'; Expected = $null }
            @{ Verdict = 'passes'; Owner = 'S-1-5-21-1-2-3-512'; Expected = $true }
        ) {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'pc1' -Class @('top', 'person', 'user', 'computer')
                Get-ObjectRow -Name 'k' -Owner $Owner -Class $null `
                    -Dn "CN=2025-01-02T03:04:05-08:00$script:guid,CN=pc1,DC=contoso,DC=com"
            )

            Test-MtAnssiAdObjectOwner | Should -Be $Expected
            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -notmatch 'Left out' -and
                ($SkippedCustomReason -match '1 hide their class') -eq ($null -eq $Expected)
            }
        }

        It 'counts an object below a computer named <Label> as not assessed' -ForEach @(
            @{ Label = 'with a GUID alone'; Name = '' }
            @{ Label = 'with a GUID after other text'; Name = 'svc' }
            @{ Label = 'with a time stamp without zone'; Name = '2025-01-02T03:04:05' }
            @{ Label = 'with text before the time stamp'; Name = 'x2025-01-02T03:04:05-08:00' }
        ) {
            $guid = '{0C2F1E6A-3B0E-4C53-8E5C-0F2B5C6D7E8F}'
            Use-Ad -Row @(
                Get-ObjectRow -Name 'pc1' -Class @('top', 'person', 'user', 'computer')
                Get-ObjectRow -Name 'h' -Owner $script:stranger -Class $null `
                    -Dn "CN=$Name$guid,CN=pc1,DC=contoso,DC=com"
            )

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match '1 hide their class' -and
                $SkippedCustomReason -notmatch 'Left out'
            }
        }
        It 'counts data named like BitLocker data that is not below a computer' {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'a'
                Get-ObjectRow -Name 'b' -Owner $script:stranger -Class $null `
                    -Dn "CN=2025-01-02T03:04:05-08:00$script:guid,OU=Staff,DC=contoso,DC=com"
            )

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty
        }

        It 'is counted beside a finding, which still fails the test' {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'alice' -Owner $script:stranger
                Get-ObjectRow -Name 'hidden' -Owner $script:stranger -Class $null
            )

            Test-MtAnssiAdObjectOwner | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 objects older' -and $Result -match '1 hide their class' -and
                $Result -notmatch 'hidden'
            }
        }

        It 'is left out when it was created in the last 7 days' {
            Use-Ad -Row @(
                Get-ObjectRow -Name 'a'
                Get-ObjectRow -Name 'hidden' -Owner $script:stranger -Class $null -Age 2
            )

            Test-MtAnssiAdObjectOwner | Should -Be $true
        }
    }

    It 'does not judge an object of another class' {
        Use-Ad -Row @(
            Get-ObjectRow -Name 'a'
            Get-ObjectRow -Name 'c' -Owner 'S-1-5-21-1-2-3-1105' -Class @('top', 'contact')
        )

        Test-MtAnssiAdObjectOwner | Should -Be $true
    }

    Context 'an Exchange health mailbox' {
        BeforeAll {
            $script:monitoring = 'CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects,' +
            'DC=contoso,DC=com'
            $script:exchangeServer = 'S-1-5-21-1-2-3-1137'
            $script:healthName = 'HealthMailboxf6a33453a083453bb613ebd48e885d44'
        }

        It 'is left out, as ANSSI does, and the result says so, when <Name>' -ForEach @(
            @{ Name = 'its class was read'; Class = @('top', 'person', 'user'); Case = 'Upper' }
            @{ Name = 'the names differ in case'; Class = @('top', 'person', 'user')
                Case = 'Lower' }
            @{ Name = 'it hides its class'; Class = $null; Case = 'Upper' }
        ) {
            $dn = "CN=$healthName,$monitoring"
            if ($Case -eq 'Lower') { $dn = $dn.ToLowerInvariant() }
            Use-Ad -Row @(
                Get-ObjectRow -Name 'alice'
                Get-ObjectRow -Name $healthName -Dn $dn -Owner $exchangeServer -Class $Class
            )

            Test-MtAnssiAdObjectOwner | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Left out, as ANSSI does: 1 Exchange health mailbox account' -and
                $Result -match 'CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects' -and
                $Result -notmatch 'not assessed'
            }
        }

        It 'is judged like any account when <Name>' -ForEach @(
            @{ Name = 'it is in another container'
                Dn = 'CN=HealthMailboxf6a33453a083453bb613ebd48e885d44,OU=Staff,DC=contoso,DC=com' }
            @{ Name = 'it is below a container inside the monitoring container'
                Dn = 'CN=HealthMailboxf6a33453a083453bb613ebd48e885d44,CN=sub,' +
                'CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects,DC=contoso,DC=com' }
            @{ Name = 'the monitoring container is not where Exchange puts it'
                Dn = 'CN=HealthMailboxf6a33453a083453bb613ebd48e885d44,CN=Monitoring Mailboxes,' +
                'CN=Microsoft Exchange System Objects,OU=Staff,DC=contoso,DC=com' }
            @{ Name = 'its name is not followed by 32 hexadecimal digits'
                Dn = 'CN=HealthMailboxAdmin,CN=Monitoring Mailboxes,' +
                'CN=Microsoft Exchange System Objects,DC=contoso,DC=com' }
            @{ Name = 'its name has more than 32 hexadecimal digits'
                Dn = 'CN=HealthMailboxf6a33453a083453bb613ebd48e885d44ab,CN=Monitoring Mailboxes,' +
                'CN=Microsoft Exchange System Objects,DC=contoso,DC=com' }
        ) {
            Use-Ad -Row @(Get-ObjectRow -Name 'h' -Dn $Dn -Owner $exchangeServer)

            Test-MtAnssiAdObjectOwner | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 objects older than 7 days' -and $Result -match '1137' -and
                $Result -notmatch 'health mailbox'
            }
        }

        It 'is not mentioned when the domain has none' {
            Use-Ad

            Test-MtAnssiAdObjectOwner | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'health mailbox' }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the owner of an object could not be read' {
            Use-Ad -Row @((Get-ObjectRow -Name 'a'), (Get-ObjectRow -Name 'hidden' -Owner $null))

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'read or judged were not assessed: 1\.'
            }
        }

        It 'is skipped when an owner may be Enterprise Admins but the root SID is unknown' {
            Use-Ad -Forest 'root.com' -Row @(
                Get-ObjectRow -Name 'a'
                Get-ObjectRow -Name 'b' -Owner 'S-1-5-21-7-8-9-519'
            )

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'not assessed: 1\.' -and
                $SkippedCustomReason -match 'forest root domain.* was not found among the trusts'
            }
        }

        It 'is skipped when no object is found' {
            Use-Ad -Row @()

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'found no user' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped with the error when the owners cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Server down'
            }
        }

        It 'is skipped when the SID of the domain was not read' {
            Use-Ad -DomainSid 'S-1-5-32'

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'SID of the domain'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdObjectOwner | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
