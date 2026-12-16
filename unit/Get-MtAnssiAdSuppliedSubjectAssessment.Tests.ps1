BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:templates = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,' +
    'CN=Configuration,DC=x'
    $script:enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'

    # A template: whether the requester supplies the subject, who may enroll, and whether its
    # name flags and descriptor came back.
    function Get-TemplateRow {
        param([string] $Name, [string[]] $Enroller = @(), [switch] $NoFlag,
            [switch] $NoDescriptor, [switch] $NoClass, [int] $Flag = 1)
        $ace = @(foreach ($sid in $Enroller) {
                @{ Type = 5; Sid = $sid; Flags = 0; Mask = 0x100; ObjectType = $script:enroll }
            })
        $attribute = @{
            name = @($Name)
            pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2')
        }
        if (-not $NoClass) { $attribute['objectClass'] = @('top', 'pKICertificateTemplate') }
        if (-not $NoFlag) { $attribute['msPKI-Certificate-Name-Flag'] = @([string]$Flag) }
        if (-not $NoDescriptor) {
            $attribute['nTSecurityDescriptor'] = @(, (ConvertTo-BinaryDescriptor -Ace $ace))
        }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,$script:templates"; Attribute = $attribute
        }
    }

    function Get-Assessment {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Template',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([object[]] $Template, [string[]] $Published = @(), [switch] $HideService)
        $attribute = @{ name = @('CA1'); certificateTemplates = $Published }
        if (-not $HideService) { $attribute['objectClass'] = @('top', 'pKIEnrollmentService') }
        $all = @($Template) + @([PSCustomObject]@{
                DistinguishedName = 'CN=CA1,CN=Enrollment Services,CN=Public Key Services,' +
                'CN=Services,CN=Configuration,DC=x'
                Attribute         = $attribute
            })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -eq '(objectClass=*)'
        } -MockWith ({ $all }.GetNewClosure())
        $state = [PSCustomObject]@{
            RootDSE          = [PSCustomObject]@{
                DefaultNamingContext       = 'DC=x'
                ConfigurationNamingContext = 'CN=Configuration,DC=x'
                SchemaNamingContext        = 'CN=Schema,CN=Configuration,DC=x'
            }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x'
            }
        }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            $trusted = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]@('S-1-5-21-1-2-3-512'))
            Get-MtAnssiAdSuppliedSubjectAssessment -AdState $State -TrustedSid $trusted
        }
    }
}

Describe 'Get-MtAnssiAdSuppliedSubjectAssessment' {
    It 'requests msPKI-Certificate-Application-Policy in the PKI search attributes' {
        $null = Get-Assessment -Template @(Get-TemplateRow -Name 'Web' -Enroller 'S-1-5-11')

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -eq '(objectClass=*)' -and
            $Attribute -contains 'msPKI-Certificate-Application-Policy'
        }
    }

    It 'reports who outside the trusted set may enroll in a template naming logon certificates' {
        $result = Get-Assessment -Template @(
            Get-TemplateRow -Name 'Web' -Enroller 'S-1-5-11', 'S-1-5-21-1-2-3-512'
            Get-TemplateRow -Name 'Safe' -Enroller 'S-1-5-11' -Flag 0
        ) -Published 'Web'

        @($result.Judged.Name) | Should -Be @('Web')
        @($result.Finding.Sid) | Should -Be @('S-1-5-11')
        $result.Finding[0].Published | Should -Be $true
        @($result.Unread).Count | Should -Be 0
    }

    It 'returns a template as not assessed when its <Name> was not returned' -ForEach @(
        @{ Name = 'name flags'; Kind = 'flag' }
        @{ Name = 'security descriptor'; Kind = 'descriptor' }
        @{ Name = 'class'; Kind = 'class' }
    ) {
        $row = switch ($Kind) {
            'flag' { Get-TemplateRow -Name 'Hidden' -Enroller 'S-1-5-11' -NoFlag }
            'class' { Get-TemplateRow -Name 'Hidden' -Enroller 'S-1-5-11' -NoClass }
            'descriptor' { Get-TemplateRow -Name 'Hidden' -NoDescriptor }
        }

        $result = Get-Assessment -Template @($row, (Get-TemplateRow -Name 'User'))

        @($result.Unread.Name) | Should -Be @('Hidden')
        @($result.Finding).Count | Should -Be 0
    }

    It 'returns a published name that matches no template as not assessed' -ForEach @(
        @{ HideService = $false }
        @{ HideService = $true }
    ) {
        $result = Get-Assessment -HideService:$HideService -Published 'web', 'Gone', 'gone' `
            -Template @(Get-TemplateRow -Name 'Web')

        @($result.Unread.Name) | Should -Be @('Gone')
        $result.Unread[0].Unread | Should -Be $true
    }

    It 'judges a template that is only partly assessed, and counts it' {
        Mock Get-MtAnssiAdClassProblem -ModuleName Maester -MockWith { 'Partly read.' }

        $result = Get-Assessment -Template @(Get-TemplateRow -Name 'Web' -Enroller 'S-1-5-11')

        @($result.Finding.Sid) | Should -Be @('S-1-5-11')
        @($result.Unread.Name) | Should -Be @('Web')
    }

    It 'counts a published template that hides its name once, by its distinguished name' {
        $row = Get-TemplateRow -Name 'Web' -NoFlag
        $row.Attribute.Remove('name')

        $result = Get-Assessment -Template @($row) -Published 'web'

        @($result.Unread.Name) | Should -Be @('Web')
    }

    It 'reads every object below Public Key Services, since a class filter misses hidden classes' {
        $null = Get-Assessment -Template @()

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(objectClass=*)' -and
            $SearchBase -eq 'CN=Public Key Services,CN=Services,CN=Configuration,DC=x' -and
            $SecurityDescriptorFlags -eq 7 -and
            $Attribute -contains 'msPKI-Certificate-Name-Flag' -and
            $Attribute -contains 'certificateTemplates'
        }
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -like '(|(objectClass=certificationAuthority)*'
        }
    }
}
