function Test-MtAnssiAdHiddenClassRelevant {
    <#
    .SYNOPSIS
    Tells whether an object that hides its class must be judged as a possible user, group,
    computer, OU or GPO.

    .DESCRIPTION
    Windows itself hides the class of some objects from ordinary accounts (their default
    security descriptor grants them nothing). Counting them as not assessed would skip the test
    in every domain, so they are told by their place or name and left out:

    - everything below CN=System, such as the DPAPI secrets and the password settings, except
      CN=Policies, which holds the GPOs. The schema allows users and groups there, but creating
      or moving one takes a right on CN=System that ordinary accounts do not have by default;
    - the NTDS Quotas, TPM Devices and Infrastructure objects of the domain root and what is
      below them, where the default schema does not allow these classes;
    - the BitLocker recovery information of a computer, told by its name and place
      (Test-MtAnssiAdBitLockerName), when its owner was not read either. Its default security
      descriptor grants access only to Domain Admins and SYSTEM, so an ordinary account that can
      read the owner does not face real BitLocker data. Any other object below a computer counts,
      since a group managed service account may be stored there.

    This is no proof: an object among them may still be one of those that ANSSI judges.
    Select-MtAnssiAdOwnedRow counts what was left out. An object with a SID is never left out.

    Any other object without a class may be one of them: returns $true.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER ComputerDn
    The distinguished names of the computers read.

    .PARAMETER HasSid
    The search returned an objectSid for the object.

    .PARAMETER HasOwner
    The search returned the security descriptor, with the owner, of the object.

    .EXAMPLE
    Test-MtAnssiAdHiddenClassRelevant -DistinguishedName $dn -DomainDn 'DC=x' -ComputerDn $set

    Returns $false for CN=BCKUPKEY_P Secret,CN=System,DC=x.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $ComputerDn,

        [switch] $HasSid,

        [switch] $HasOwner
    )

    if ($HasSid) { return $true }
    $policies = "CN=Policies,CN=System,$DomainDn"
    if (Test-MtAnssiAdDnBelow -DistinguishedName $DistinguishedName -ContainerDn $policies) {
        return $true
    }
    foreach ($name in 'System', 'NTDS Quotas', 'TPM Devices', 'Infrastructure') {
        $container = "CN=$name,$DomainDn"
        if ($DistinguishedName -eq $container -or (Test-MtAnssiAdDnBelow -ContainerDn $container `
                    -DistinguishedName $DistinguishedName)) { return $false }
    }

    if ($HasOwner) { return $true }
    return -not (Test-MtAnssiAdBitLockerName -DistinguishedName $DistinguishedName `
            -ComputerDn $ComputerDn)
}
