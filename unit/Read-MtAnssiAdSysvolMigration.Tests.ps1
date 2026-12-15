BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:system = 'CN=System,DC=contoso,DC=com'
    $script:globalDn = "CN=DFSR-GlobalSettings,$script:system"
    $script:replicaDn =
    "CN=Domain System Volume (SYSVOL share),CN=File Replication Service,$script:system"

    $script:localDn =
    'CN=DFSR-LocalSettings,CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
    $script:otherDn = 'CN=DFSR-LocalSettings,CN=FS1,OU=Servers,DC=contoso,DC=com'

    function Get-RowFixture {
        param([string] $Dn, [hashtable] $Attribute = @{})
        [PSCustomObject]@{ DistinguishedName = $Dn; Attribute = $Attribute }
    }

    function Get-ControllerFixture {
        param([string] $Name)
        [PSCustomObject]@{ Computer = [PSCustomObject]@{
                Name              = $Name
                DistinguishedName = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com" } }
    }

    function Use-Directory {
        param(
            [AllowNull()] [object[]] $GlobalRow = @(),
            [AllowNull()] [object[]] $Local = @(),
            [AllowNull()] [object[]] $Replica = @(),
            [object[]] $Member = @(),
            [ValidateSet('', 'Global', 'Local', 'Replica', 'Member')] [string] $FailOn = ''
        )
        $fail = $FailOn
        $rows = @{ Global = $GlobalRow; Local = $Local; Replica = $Replica; Member = $Member }
        foreach ($name in $rows.Keys) {
            $row = $rows[$name]
            $filter = switch ($name) {
                'Global' { { $Filter -eq '(cn=DFSR-GlobalSettings)' } }
                'Local' { { $Filter -eq '(cn=DFSR-LocalSettings)' } }
                'Replica' { { $Filter -like '(cn=Domain System Volume \28SYSVOL*' } }
                'Member' { { $SearchBase -like 'CN=Domain System Volume (SYSVOL share),*' } }
            }
            $mine = $name
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter $filter -MockWith (
                { if ($fail -eq $mine) { throw 'LDAP timeout' }; $row }.GetNewClosure())
        }
    }

    function Read-Migration {
        param(
            [object[]] $Controller = @(Get-ControllerFixture -Name 'DC1'),
            [object[]] $Missing = @()
        )
        InModuleScope Maester -Parameters @{ C = $Controller; M = $Missing } {
            $state = [PSCustomObject]@{
                RootDSE          = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
                ProtocolEvidence = [PSCustomObject]@{
                    ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
                    DefaultNamingContext = 'DC=contoso,DC=com' }
            }
            Read-MtAnssiAdSysvolMigration -State $state -Controller $C -Missing $M
        }
    }
}

Describe 'Read-MtAnssiAdSysvolMigration' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    It 'reads the global flags, the local flags of the controllers and the NTFRS members' {
        Use-Directory -GlobalRow @(Get-RowFixture -Dn $script:globalDn `
                -Attribute @{ 'msDFSR-Flags' = @('32') }) `
            -Local @(
            Get-RowFixture -Dn $script:localDn -Attribute @{ 'msDFSR-Flags' = @('96') }) `
            -Replica @(Get-RowFixture -Dn $script:replicaDn) `
            -Member @(
            Get-RowFixture -Dn $script:replicaDn
            Get-RowFixture -Dn "CN=DC1,$script:replicaDn"
            Get-RowFixture -Dn "CN=DC2,$script:replicaDn")

        $read = Read-Migration

        $read.Reason | Should -BeNullOrEmpty
        $read.GlobalFlag | Should -Be '32'
        $read.Local.Count | Should -Be 1
        $read.Local[0].Name | Should -Be 'DC1'
        $read.Local[0].Value | Should -Be '96'
        $read.FrsMemberCount | Should -Be 2
        $read.Note | Should -Match 'CONTOSO\\\\reader'
    }

    It 'ignores local settings of computers that are no domain controller' {
        Use-Directory -GlobalRow @(Get-RowFixture -Dn $script:globalDn `
                -Attribute @{ 'msDFSR-Flags' = @('48') }) `
            -Local @(
            Get-RowFixture -Dn $script:localDn -Attribute @{ 'msDFSR-Flags' = @('48') }
            Get-RowFixture -Dn $script:otherDn -Attribute @{ 'msDFSR-Flags' = @('16') })

        $read = Read-Migration

        $read.Reason | Should -BeNullOrEmpty
        $read.Local.Count | Should -Be 1
        $read.Local[0].Name | Should -Be 'DC1'
    }

    It 'gives no global flag and no member when the domain holds none' {
        Use-Directory -GlobalRow @(Get-RowFixture -Dn $script:globalDn) `
            -Local @(Get-RowFixture -Dn $script:localDn)

        $read = Read-Migration

        $read.Reason | Should -BeNullOrEmpty
        $read.GlobalFlag | Should -BeNullOrEmpty
        $read.FrsMemberCount | Should -Be 0
    }

    It 'fails closed when CN=DFSR-GlobalSettings is not returned' {
        Use-Directory -Local @(Get-RowFixture -Dn $script:localDn `
                -Attribute @{ 'msDFSR-Flags' = @('16') })

        $read = Read-Migration

        $read.Reason | Should -Match 'CN=DFSR-GlobalSettings'
        $read.Local.Count | Should -Be 1
        $read.Local[0].Value | Should -Be '16'
    }

    It 'fails closed when CN=DFSR-LocalSettings is not returned for a controller' {
        Use-Directory -GlobalRow @(Get-RowFixture -Dn $script:globalDn `
                -Attribute @{ 'msDFSR-Flags' = @('16') })

        $read = Read-Migration

        $read.Reason | Should -Match 'CN=DFSR-LocalSettings'
        $read.GlobalFlag | Should -Be '16'
    }

    It 'does not require CN=DFSR-LocalSettings for a controller already in Missing' {
        $dc1 = Get-ControllerFixture -Name 'DC1'
        $dc2 = Get-ControllerFixture -Name 'DC2'
        Use-Directory -GlobalRow @(Get-RowFixture -Dn $script:globalDn `
                -Attribute @{ 'msDFSR-Flags' = @('48') }) `
            -Local @(Get-RowFixture -Dn $script:localDn -Attribute @{ 'msDFSR-Flags' = @('48') })

        $read = Read-Migration -Controller @($dc1, $dc2) -Missing @($dc2)

        $read.Reason | Should -BeNullOrEmpty
        $read.Local.Count | Should -Be 1
    }

    It 'does not take an object of the same name below the global settings for them' {
        Use-Directory -GlobalRow @(
            Get-RowFixture -Dn "CN=DFSR-GlobalSettings,CN=Other,$script:system" `
                -Attribute @{ 'msDFSR-Flags' = @('16') }) `
            -Local @(Get-RowFixture -Dn $script:localDn)

        $read = Read-Migration

        $read.GlobalFlag | Should -BeNullOrEmpty
        $read.Reason | Should -Match 'CN=DFSR-GlobalSettings'
    }

    It 'gives the reason when a search fails (<Fail>)' -ForEach @(
        @{ Fail = 'Global' }
        @{ Fail = 'Local' }
        @{ Fail = 'Replica' }
    ) {
        Use-Directory -FailOn $Fail

        $read = Read-Migration

        $read.Reason | Should -Match 'could not be read|not read|failed'
    }

    It 'preserves GlobalFlag when the local settings search fails' {
        Use-Directory -GlobalRow @(Get-RowFixture -Dn $script:globalDn `
                -Attribute @{ 'msDFSR-Flags' = @('16') }) -FailOn 'Local'

        $read = Read-Migration

        $read.GlobalFlag | Should -Be '16'
        $read.Reason | Should -Match 'could not be read|not read|failed'
    }

    It 'gives the reason when the NTFRS members cannot be read' {
        Use-Directory -GlobalRow @(Get-RowFixture -Dn $script:globalDn) `
            -Local @(Get-RowFixture -Dn $script:localDn) `
            -Replica @(Get-RowFixture -Dn $script:replicaDn) -FailOn 'Member'

        (Read-Migration).Reason | Should -Not -BeNullOrEmpty
    }
}
