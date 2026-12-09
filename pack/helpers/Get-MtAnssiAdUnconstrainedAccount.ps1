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

    Only writable domain controllers that a writable domain controller entry points to are left
    out: unconstrained delegation is their default. A read-only domain controller does not have it
    by default (its typical userAccountControl is 0x5001000), and a computer that only claims to
    be a domain controller, by its flags or its primary group, is reported.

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

    $controllerNames = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($controller in @(Get-MtAnssiAdDomainController -Computer $Computer `
                -DomainController $DomainController)) {
        # The entry was matched through the distinguished name, so the name is never empty.
        if ("$($controller.Type):$($controller.EntryType)" -eq 'Writable:Writable') {
            $null = $controllerNames.Add([string]$controller.DistinguishedName)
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
                $controllerNames.Contains([string]$item.DistinguishedName)) {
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
