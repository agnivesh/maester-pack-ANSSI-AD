function Test-MtAnssiAdHiddenClassRelevant {
    <#
    .SYNOPSIS
    Tells whether an object that hides its class may be a user, group, computer, OU or GPO.

    .DESCRIPTION
    Windows itself hides the class of some objects from ordinary accounts (their default
    security descriptor grants them nothing). None of these is a user, computer, managed service
    account, group, organizational unit or GPO, so they are told by their names (an object with
    a SID is none of them, whatever its name):

    - everything below CN=System, such as the DPAPI secrets and the password settings, except
      CN=Policies, which holds the GPOs. Creating or moving an object there takes a right on
      CN=System that ordinary accounts do not have;
    - the NTDS Quotas, TPM Devices and Infrastructure objects of the domain root and what is
      below them, where the schema does not allow these classes;
    - the BitLocker recovery information of a computer: directly below a computer, with a name
      that ends with a GUID in braces. Any other object below a computer counts, since a group
      managed service account may be stored there. One that takes such a name and hides its SID
      as well is missed.

    Any other object without a class may be one of them: returns $true.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER ComputerDn
    The distinguished names of the computers read.

    .PARAMETER HasSid
    The search returned an objectSid for the object.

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

        [switch] $HasSid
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

    $bitLocker = '^CN=[^,]*\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\},(?<parent>.+)$'
    if ($DistinguishedName -match $bitLocker) {
        return -not $ComputerDn.Contains($Matches['parent'])
    }
    return $true
}
