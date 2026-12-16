function Test-MtAnssiAdPrivilegedServicePrincipalName {
    <#
    .SYNOPSIS
    ANSSI-AD-034: Privileged user accounts should not have a service principal name.

    .DESCRIPTION
    Fails when a privileged user account, enabled or disabled, has a servicePrincipalName. Any
    domain user can then request a service ticket encrypted with a key derived from its password
    and try to crack it offline (Kerberoasting). Computer accounts, managed service accounts and
    group managed service accounts included, are not evaluated: ANSSI accepts them.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete.

    Corresponds to the ANSSI Active Directory checkpoint vuln_spn_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedServicePrincipalName

    Returns $true when no privileged user account has a service principal name, $false when
    one has, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.034.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.034',
        Title = 'Privileged user accounts should not have a service principal name',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1558.003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedServicePrincipalName'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @($privileged.Account | Where-Object { $_.Kind -eq 'User' })
    $candidates = @($accounts | Where-Object { @($_.Item.ServicePrincipalName).Count -gt 0 })
    $exceptionData = Read-MtAnssiAdSpnExceptionData -State $adState -Candidate $candidates
    $rowByDn = @{}
    foreach ($row in $exceptionData.AccountRow) { $rowByDn[[string]$row.DistinguishedName] = $row }
    $psoByDn = @{}
    foreach ($row in $exceptionData.PsoRow) {
        if (@($row.Attribute['objectClass']) -contains 'msDS-PasswordSettings') {
            $psoByDn[[string]$row.DistinguishedName] = $row
        }
    }
    $findings = @($candidates | Where-Object {
            -not (Test-MtAnssiAdSpnException `
                    -AccountRow $rowByDn[[string]$_.Item.DistinguishedName] `
                    -PsoByDn $psoByDn -PsoReadable $exceptionData.PsoReadable)
        })
    $exemptCount = $candidates.Count - $findings.Count
    $passText = "None of the $($accounts.Count) privileged user accounts has a service " +
    'principal name.'
    if ($exemptCount -gt 0) {
        $passText = "None of the $($accounts.Count) privileged user accounts has a non-exempted " +
        "service principal name ($exemptCount met the ANSSI PSO and AES-only exception)."
    }
    $failText = "$($findings.Count) of $($accounts.Count) privileged user accounts have a " +
    'service principal name. Any domain user can request a ticket for them and try to crack ' +
    'their password offline.'
    if ($exceptionData.Note) { $failText = "$failText $($exceptionData.Note)" }
    $text = @{
        Scope  = 'privileged user accounts'
        Unread = ''
        Pass   = $passText
        Fail   = $failText
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding $findings `
        -Unassessed 0 -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Service principal names' = { @($_.Item.ServicePrincipalName) -join ', ' }
            'Password last set'       = { Format-MtAnssiAdDate $_.Item.PasswordLastSet }
            'Last logon'              = { Format-MtAnssiAdDate $_.Item.LastLogonDate -NullText 'Unknown' }
        })
}
