function Get-MtAnssiAdUnconstrainedAccount {
    <#
    .SYNOPSIS
    Finds the enabled accounts trusted for unconstrained delegation, except writable domain
    controllers.

    .DESCRIPTION
    An enabled user or computer account is returned with Assessed true when it has the
    TRUSTED_FOR_DELEGATION flag. An account whose enabled or delegation state was not read is
    returned with Assessed false when it could be such an account: the caller reports it as not
    assessed. Disabled accounts are left out because they cannot authenticate, and so are the
    accounts known not to be trusted for delegation.

    Only writable domain controllers are left out: unconstrained delegation is their default. A
    computer is one when its userAccountControl has SERVER_TRUST_ACCOUNT (0x2000) without
    PARTIAL_SECRETS_ACCOUNT, and a writable domain controller entry points to it. A read-only
    domain controller does not have the flag by default (its typical userAccountControl is
    0x5001000), and a computer that only claims to be a domain controller, by its primary group or
    an entry alone, is reported. A computer whose userAccountControl was not read is never left
    out.

    The accounts are read in plain loops: directories can hold hundreds of thousands of accounts
    and a script block per account is several times slower.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdUnconstrainedAccount -User $users -Computer $computers -DomainController $entries

    Returns one object with Type, Name, DistinguishedName, OperatingSystem, LastLogonDate and
    Assessed for each account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    # The controllers hold the very account objects of $Computer: compare the objects, not names.
    $controllerAccounts = [System.Collections.Generic.HashSet[object]]::new(
        [System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    foreach ($controller in @(Get-MtAnssiAdDomainController -Computer $Computer `
                -DomainController $DomainController)) {
        # SERVER_TRUST_ACCOUNT (0x2000) set and PARTIAL_SECRETS_ACCOUNT (0x04000000) cleared.
        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value $controller.Computer.UserAccountControl
        $serverTrustOnly = ($flags -band 0x04002000) -eq 0x2000
        if ("$($controller.EntryType):$serverTrustOnly" -eq 'Writable:True') {
            $null = $controllerAccounts.Add($controller.Computer)
        }
    }

    # Key: Enabled:TrustedForDelegation, where a value that was not read is empty. A key that is
    # not listed (disabled, or not trusted) leaves the account out.
    $assessedByState = @{ 'True:True' = $true; 'True:' = $false; ':True' = $false; ':' = $false }

    $found = [System.Collections.Generic.List[object]]::new()
    $accountsByType = [ordered]@{ User = $User; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            $state = '{0}:{1}' -f $item.Enabled, $item.TrustedForDelegation
            if ($null -eq $item -or -not $assessedByState.ContainsKey($state) -or
                $controllerAccounts.Contains($item)) {
                continue
            }
            $found.Add([PSCustomObject]@{
                    Type              = $type
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    OperatingSystem   = $item.OperatingSystem
                    LastLogonDate     = $item.LastLogonDate
                    Assessed          = $assessedByState[$state]
                })
        }
    }

    Write-Verbose "Accounts possibly trusted for unconstrained delegation: $($found.Count)"
    return $found.ToArray()
}
