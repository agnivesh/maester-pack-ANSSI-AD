BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.004.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPkiWeakCertificate {
        InModuleScope Maester { Test-MtAnssiAdPkiWeakCertificate }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # A self-signed RSA certificate made by .NET, as the directory stores it.
    function New-CertificateByte {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([int] $Bits = 2048)
        $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=Contoso Root CA', [System.Security.Cryptography.RSA]::Create($Bits),
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $now = [System.DateTimeOffset]::UtcNow
        , $request.CreateSelfSigned($now.AddDays(-1), $now.AddYears(1)).RawData
    }

    # The objects the search returns: one per entry of CertificateCount, with that many values.
    function Use-Ad {
        param([int[]] $CertificateCount = @(2, 1), [object[]] $Certificate, [int] $Unread = 0,
            [string[]] $UnreadClass = @('top', 'certificationAuthority'), [int] $NoCertificate = 0,
            [string[]] $Hidden = @(), [object[]] $Other = @(), [string] $DsHeuristics = '0',
            [switch] $NoConfiguration)
        $state = [PSCustomObject]@{
            Configuration    = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            RootDSE          = [PSCustomObject]@{
                ConfigurationNamingContext = 'CN=Configuration,DC=contoso,DC=com'
            }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'; DefaultNamingContext = 'DC=x'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        $objects = @(foreach ($count in $CertificateCount) {
                $values = @(foreach ($n in 1..$count) { , [byte[]](0x30, $n) })
                if ($PSBoundParameters.ContainsKey('Certificate')) { $values = $Certificate }
                [PSCustomObject]@{
                    DistinguishedName = "CN=o$count,CN=AIA,CN=Public Key Services,CN=Services," +
                    'CN=Configuration,DC=contoso,DC=com'
                    Attribute         = @{
                        cACertificate = $values; objectClass = @('top', 'certificationAuthority')
                    }
                }
            })
        # An object returned without its cACertificate value, as when the reader cannot read it.
        $unreadable = @{}
        if ($UnreadClass) { $unreadable['objectClass'] = $UnreadClass }
        for ($n = 1; $n -le $Unread; $n++) {
            $objects += [PSCustomObject]@{
                DistinguishedName = "CN=hidden$n,CN=AIA,CN=Public Key Services,CN=Services," +
                'CN=Configuration,DC=contoso,DC=com'
                Attribute         = $unreadable
            }
        }
        # An enrollment service without a certificate.
        for ($n = 1; $n -le $NoCertificate; $n++) {
            $objects += [PSCustomObject]@{
                DistinguishedName = "CN=ca$n,CN=Services,CN=Configuration,DC=contoso,DC=com"
                Attribute         = @{ objectClass = @('top', 'pKIEnrollmentService') }
            }
        }
        # An object below CN=Services that hides its class.
        foreach ($name in $Hidden) {
            $objects += [PSCustomObject]@{
                DistinguishedName = "$name,CN=Services,CN=Configuration,DC=contoso,DC=com"
                Attribute         = @{}
            }
        }
        $objects = @($objects) + $Other
        # The first search finds objects by their class; the second one finds all, below one place.
        $byClass = @($objects | Where-Object {
                $_.Attribute['objectClass'] -match '^(certificationAuthority|pKIEnrollment)' })
        $below = @($objects | Where-Object {
                $_.DistinguishedName -like '*,CN=Public Key Services,CN=Services,*' })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $byClass }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -eq '(objectClass=*)'
        } -MockWith ({ $below }.GetNewClosure())
    }

    function Use-Finding {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Finding',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([object[]] $Finding = @())
        Mock Get-MtAnssiAdCertificateFinding -ModuleName Maester `
            -MockWith ({ $Finding }.GetNewClosure())
    }

    function Get-FindingFixture {
        param([string] $Subject, [int] $Level, [AllowNull()] [Nullable[datetime]] $NotAfter)
        [PSCustomObject]@{
            DistinguishedName = 'CN=NTAuthCertificates,CN=Public Key Services'
            Subject           = $Subject
            Issuer            = 'CN=Test Root CA'
            NotAfter          = $NotAfter
            Problem           = [string[]]@('DSA key', 'Signature sha1DSA, not SHA-2 or SHA-3')
            Level             = $Level
        }
    }
}

Describe 'Test-MtAnssiAdPkiWeakCertificate' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict on real certificates' {
        It 'passes for a 2048-bit RSA certificate signed with SHA-256' {
            Use-Ad -CertificateCount @(1) -Certificate @(New-CertificateByte)

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $true
        }

        It 'fails at Medium for a 1024-bit RSA certificate' {
            Use-Ad -CertificateCount @(1) -Certificate @(New-CertificateByte -Bits 1024)

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Severity -eq 'Medium' -and $Result -match 'RSA key of 1024 bits, under 2048'
            }
        }

        It 'fails at High for a value that is not a certificate' {
            Use-Ad -CertificateCount @(1) -Certificate @(, [byte[]](1, 2, 3))

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Severity -eq 'High' -and $Result -match 'The certificate cannot be parsed'
            }
        }
    }

    Context 'stores left empty' {
        It 'passes and counts no certificate for the placeholder of an empty store: <Name>' `
            -ForEach @(
            @{ Name = 'one zero byte'; Value = @(0) }
            @{ Name = 'no byte'; Value = @() }
        ) {
            Use-Ad -CertificateCount @(1) -Certificate @(, [byte[]]$Value)

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match '^None of the 0 certificates' }
        }
    }

    # cACertificate is mandatory on certificationAuthority and optional on pKIEnrollmentService;
    # AD returns a value the reader cannot read as absent (MS-ADTS 3.1.1.4.3).
    Context 'objects returned without cACertificate' {
        It 'is skipped with their number when no certificate read is weak' {
            Use-Ad -Unread 2
            Use-Finding

            $null -eq (Test-MtAnssiAdPkiWeakCertificate) | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^None of the 3 certificates read has a weak' -and
                $SkippedCustomReason -match ('Objects that hold CA certificates returned without ' +
                    'their cACertificate value were not assessed: 2 ') -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'fails and gives their number when a certificate read is weak' {
            Use-Ad -Unread 1
            Use-Finding -Finding @(Get-FindingFixture -Subject 'CN=ca' -Level 1 -NotAfter $null)

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Severity -eq 'Critical' -and
                $Result -match '^1 of the 3 certificates stored in Active Directory have' -and
                $Result -match ('Objects that hold CA certificates returned without their ' +
                    'cACertificate value were not assessed: 1 ')
            }
        }

        It 'is skipped when the class of such an object was not returned either' {
            Use-Ad -Unread 1 -UnreadClass @()
            Use-Finding

            $null -eq (Test-MtAnssiAdPkiWeakCertificate) | Should -Be $true
        }

        It 'is skipped when only enrollment services have none, and gives their number' {
            Use-Ad -NoCertificate 2
            Use-Finding

            $null -eq (Test-MtAnssiAdPkiWeakCertificate) | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -cnotmatch 'Objects that hold' -and
                $SkippedCustomReason -match ('Enrollment services returned without their ' +
                    'cACertificate value were not assessed: 2 .*CONTOSO')
            }
        }

        It 'gives the number of enrollment services without one when it <Verb>' -ForEach @(
            @{ Verb = 'fails'; Level = 1; Expected = $false }
            @{ Verb = 'is skipped'; Level = 0; Expected = $null }
        ) {
            Use-Ad -NoCertificate 3 -Unread 1
            Use-Finding -Finding @(if ($Level) {
                    Get-FindingFixture -Subject 'CN=ca' -Level $Level -NotAfter $null })

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                $text = "$Result$SkippedCustomReason"
                $text -match 'Objects that hold CA certificates .* were not assessed: 1 ' -and
                $text -match 'Enrollment services returned .* were not assessed: 3 '
            }
        }

        It 'does not mention enrollment services when all have a certificate' {
            Use-Ad
            Use-Finding

            $null = Test-MtAnssiAdPkiWeakCertificate

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'Enrollment services' }
        }

        It 'judges only the objects whose cACertificate was returned' {
            Use-Ad -Unread 1
            Use-Finding

            $null = Test-MtAnssiAdPkiWeakCertificate

            Should -Invoke Get-MtAnssiAdCertificateFinding -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { @($Object).Count -eq 2 }
        }
    }

    Context 'objects that may have been missed' {
        It '<Verb> when <Name> hides its class, and counts it' -ForEach @(
            @{ Verb = 'is skipped'; Level = 0; Expected = $null; Name = 'an AIA object'
                Dn = 'CN=ca,CN=AIA,CN=Public Key Services' }
            @{ Verb = 'is skipped'; Level = 0; Expected = $null; Name = 'the NTAuth store'
                Dn = 'CN=NTAuthCertificates,CN=Public Key Services' }
            @{ Verb = 'fails'; Level = 1; Expected = $false; Name = 'an AIA object'
                Dn = 'CN=ca,CN=AIA,CN=Public Key Services' }
        ) {
            Use-Ad -Hidden $Dn
            Use-Finding -Finding @(if ($Level) {
                    Get-FindingFixture -Subject 'CN=ca' -Level $Level -NotAfter $null })

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('Not assessed: 1 objects that hide their ' +
                    'class from the identity and may be objects that hold CA certificates\. ')
            }
        }

        It '<Verb> when an object hides its class but shows a <Name> certificate' -ForEach @(
            @{ Verb = 'fails'; Name = 'weak'; Bits = 1024; Expected = $false }
            @{ Verb = 'passes'; Name = 'strong'; Bits = 2048; Expected = $true }
        ) {
            Use-Ad -CertificateCount @() -Other @([PSCustomObject]@{
                    DistinguishedName = 'CN=h,CN=AIA,CN=Public Key Services,CN=Services,' +
                    'CN=Configuration,DC=contoso,DC=com'
                    Attribute         = @{ cACertificate = @(, (New-CertificateByte -Bits $Bits)) }
                })

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'the 1 certificates stored' -and $Result -notmatch 'Not assessed'
            }
        }

        It 'judges an object outside CN=Public Key Services, found by its class' {
            Use-Ad -CertificateCount @() -Other @([PSCustomObject]@{
                    DistinguishedName = 'CN=o,CN=Services,CN=Configuration,DC=contoso,DC=com'
                    Attribute         = @{
                        objectClass   = @('top', 'certificationAuthority')
                        cACertificate = @(, (New-CertificateByte -Bits 1024))
                    }
                })

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $false
        }

        It 'passes with objects that hide their class in other places, and states the limit' {
            Use-Ad -Hidden 'CN=k,CN=Master Root Keys,CN=Group Key Distribution Service',
            'CN=t,CN=Certificate Templates,CN=Public Key Services', 'CN=Public Key Servicesx'
            Use-Finding

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match ('An object that hides its class goes unnoticed outside CN=Public ' +
                    'Key Services, and below its CN=Certificate Templates when it hides its ' +
                    'certificates too\.') -and
                $Result -notmatch 'Not assessed'
            }
        }

        It 'leaves out the objects of other classes without a count' {
            Use-Ad -Unread 1 -UnreadClass 'top', 'container'
            Use-Finding

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch 'ot assessed|dSHeuristics'
            }
        }

        It '<Verb> in List Object mode, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Level = 0; Expected = $null }
            @{ Verb = 'fails'; Level = 1; Expected = $false }
        ) {
            Use-Ad -DsHeuristics '001'
            Use-Finding -Finding @(if ($Level) {
                    Get-FindingFixture -Subject 'CN=ca' -Level $Level -NotAfter $null })

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration
            Use-Finding

            Test-MtAnssiAdPkiWeakCertificate | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Ad -DsHeuristics ''
            Use-Finding

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'List Object mode' }
        }
    }

    Context 'verdict and severity' {
        It 'passes when no certificate is weak and reports the most severe level' {
            Use-Ad
            Use-Finding

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Severity -eq 'Critical' -and
                $Result -match '^None of the 3 certificates stored in Active Directory has a' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'passes when no certificate is stored' {
            Use-Ad -CertificateCount @()
            Use-Finding

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match '^None of the 0 certificates' }
        }

        It 'fails with severity <Expected> for certificates of level <Levels>' -ForEach @(
            @{ Levels = '1'; Expected = 'Critical' }
            @{ Levels = '2'; Expected = 'High' }
            @{ Levels = '3'; Expected = 'Medium' }
            @{ Levels = '3,2'; Expected = 'High' }
            @{ Levels = '3,1,2'; Expected = 'Critical' }
        ) {
            $finding = @($Levels -split ',' | ForEach-Object {
                    Get-FindingFixture -Subject "CN=ca$_" -Level ([int]$_) -NotAfter $null })
            Use-Ad
            Use-Finding -Finding $finding

            Test-MtAnssiAdPkiWeakCertificate | Should -Be $false

            $count = $finding.Count
            Should -Invoke @detail -ParameterFilter {
                $Severity -eq $Expected -and
                $Result -match "^$count of the 3 certificates stored in Active Directory have"
            }
        }
    }

    Context 'result text' {
        It 'lists the certificates with their expiry, problems and severity' {
            $date = [datetime]::new(2019, 3, 5, 0, 0, 0, [System.DateTimeKind]::Utc)
            Use-Ad
            Use-Finding -Finding @(Get-FindingFixture -Subject 'CN=Old_CA' -Level 1 -NotAfter $date)

            $null = Test-MtAnssiAdPkiWeakCertificate

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match (('\| CN=NTAuthCertificates,CN=Public Key' +
                        ' Services \| ') +
                    'CN=Old_CA \| CN=Test Root CA \| True \| 2019-03-05 \| DSA key; Signature sha1DSA, not SHA-2 or SHA-3 ' +
                    '\| Critical \|')
            }
        }

        It 'shows Unknown for a certificate without an expiry date' {
            Use-Ad
            Use-Finding -Finding @(Get-FindingFixture -Subject '' -Level 2 -NotAfter $null)

            $null = Test-MtAnssiAdPkiWeakCertificate

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\|  \| CN=Test Root CA \| Unknown \| Unknown \| .* \| High \|'
            }
        }
    }

    Context 'data read' {
        It 'reads the certificates below the Services container of the configuration partition' {
            Use-Ad
            Use-Finding

            $null = Test-MtAnssiAdPkiWeakCertificate

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq 'CN=Services,CN=Configuration,DC=contoso,DC=com' -and
                $Filter -eq ('(|(objectClass=certificationAuthority)' +
                    '(objectClass=pKIEnrollmentService))') -and
                $Attribute -contains 'objectClass' -and
                $BinaryAttribute -contains 'cACertificate'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq ('CN=Public Key Services,CN=Services,CN=Configuration,' +
                    'DC=contoso,DC=com') -and $Filter -eq '(objectClass=*)'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 2 -Exactly
            Should -Invoke Get-MtAnssiAdCertificateFinding -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { @($Object).Count -eq 2 }
        }
    }

    Context 'test cannot run' {
        It 'is skipped with the error when the certificates cannot be read' {
            Use-Ad
            Use-Finding
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP failed' }

            $null -eq (Test-MtAnssiAdPkiWeakCertificate) | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'LDAP failed' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
            Should -Invoke Get-MtAnssiAdCertificateFinding -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when the RootDSE names no configuration partition' {
            Use-Ad
            $state = [PSCustomObject]@{
                RootDSE          = [PSCustomObject]@{ ConfigurationNamingContext = $null }
                ProtocolEvidence = @{}
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null -eq (Test-MtAnssiAdPkiWeakCertificate) | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'does not name the naming context'
            }
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            $null -eq (Test-MtAnssiAdPkiWeakCertificate) | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'not returned'
            }
        }
    }
}
