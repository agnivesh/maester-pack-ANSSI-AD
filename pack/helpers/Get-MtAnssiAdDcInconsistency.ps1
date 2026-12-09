function Get-MtAnssiAdDcInconsistency {
    <#
    .SYNOPSIS
    Finds the inconsistent attributes of domain controller computer accounts.

    .DESCRIPTION
    A writable domain controller computer account must have the SERVER_TRUST_ACCOUNT and
    TRUSTED_FOR_DELEGATION flags in userAccountControl and a writable domain controller entry (a
    server object with an NTDS Settings child of class nTDSDSA) that points to it.

    A read-only domain controller computer account must have the PARTIAL_SECRETS_ACCOUNT,
    TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION and WORKSTATION_TRUST_ACCOUNT flags. The entry that
    points to it, if any, must be read-only (class nTDSDSARO). A read-only account without an
    entry is not reported: a staged account gets its NTDS Settings object only when a server is
    attached to it.

    The flags of an account whose userAccountControl was not read are not checked: they are
    neither reported nor taken as set. The caller finds these accounts with
    ConvertTo-MtAnssiAdUserAccountControl and reports them as not assessed.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    Get-MtAnssiAdDcInconsistency -Controller $controllers

    Returns one object with Name, DistinguishedName, Type and Problem for each inconsistency.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller
    )

    # The leading commas keep each flag an array instead of letting the outer array flatten it.
    $requiredFlags = @{
        Writable = @(
            , @('SERVER_TRUST_ACCOUNT', 0x2000)
            , @('TRUSTED_FOR_DELEGATION', 0x80000)
        )
        ReadOnly = @(
            , @('PARTIAL_SECRETS_ACCOUNT', 0x04000000)
            , @('TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION', 0x01000000)
            , @('WORKSTATION_TRUST_ACCOUNT', 0x1000)
        )
    }
    $entryProblem = @{
        'Writable:'         = 'No domain controller entry (server object with an NTDS Settings ' +
        'object of class nTDSDSA) points to the computer account.'
        'Writable:ReadOnly' = 'A read-only domain controller entry (NTDS Settings object of ' +
        'class nTDSDSARO) points to this writable domain controller.'
        'ReadOnly:Writable' = 'A writable domain controller entry (NTDS Settings object of class ' +
        'nTDSDSA) points to this read-only domain controller.'
    }

    $problems = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Controller) {
        $texts = [System.Collections.Generic.List[string]]::new()
        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.Computer.UserAccountControl
        foreach ($required in $requiredFlags[$item.Type]) {
            if ($null -ne $flags -and ($flags -band $required[1]) -ne $required[1]) {
                $texts.Add("The userAccountControl attribute lacks the $($required[0]) flag.")
            }
        }

        $key = '{0}:{1}' -f $item.Type, $item.EntryType
        if ($entryProblem.ContainsKey($key)) {
            $texts.Add($entryProblem[$key])
        }

        foreach ($text in $texts) {
            $problems.Add([PSCustomObject]@{
                    Name              = $item.Computer.Name
                    DistinguishedName = $item.Computer.DistinguishedName
                    Type              = $item.Type
                    Problem           = $text
                })
        }
    }

    return $problems.ToArray()
}
