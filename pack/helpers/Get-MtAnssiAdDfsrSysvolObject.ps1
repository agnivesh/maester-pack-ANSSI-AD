function Get-MtAnssiAdDfsrSysvolObject {
    <#
    .SYNOPSIS
    Reads the owner and DACL of the objects that drive the DFSR replication of SYSVOL.

    .DESCRIPTION
    Finds the DFSR replication group named Domain System Volume (its name is fixed) by name below
    CN=System of the domain and reads every object of it (topology, members, content set); then
    reads, below the account of each domain controller (Get-MtAnssiAdDomainController, writable
    and read-only), the msDFSR-LocalSettings object, which all replication groups share, and the
    subscriber of SYSVOL with its subscription, whose name is Domain System Volume as well. The
    subscribers of other replication groups are left out. Every read uses
    Search-MtAnssiAdObjectSecurity: an object whose descriptor cannot be judged carries a Problem.
    The classes are picked after the search, so that an object that hides its class is seen too
    (Select-MtAnssiAdObjectOfClass).

    Returns Object (every object read), ReplicationGroupFound and ControllerWithoutSettings (the
    domain controller accounts for which no subscription of SYSVOL was returned, whether its
    subscriber was or not). A replication group that was not found, or a controller without
    settings, means either that SYSVOL is not replicated with DFSR or that the identity cannot see
    the objects: the caller decides, and must not take it for an empty set of objects. Throws when
    a search fails.

    .PARAMETER DomainDn
    The distinguished name of the domain.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Controller
    Optional pre-resolved domain controllers (from Get-MtAnssiAdDomainController). When omitted,
    the function resolves them from Computer and DomainController.

    .EXAMPLE
    Get-MtAnssiAdDfsrSysvolObject -DomainDn $dn -Computer $c -DomainController $d -Evidence $e

    Returns the DFSR objects of SYSVOL with their owner and DACL.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $DomainDn,
        [AllowNull()] [object[]] $Computer,
        [AllowNull()] [object[]] $DomainController,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller
    )

    $objects = [System.Collections.Generic.List[object]]::new()
    $named = @(Search-MtAnssiAdObjectSecurity -Evidence $Evidence -Scope Subtree `
            -SearchBase "CN=System,$DomainDn" -Filter '(cn=Domain System Volume)')
    $group = @(Select-MtAnssiAdObjectOfClass -Object $named -Class 'msDFSR-ReplicationGroup')
    foreach ($item in $group) {
        $objects.AddRange([object[]]@(Search-MtAnssiAdObjectSecurity -Evidence $Evidence `
                    -SearchBase $item.DistinguishedName -Scope Subtree))
    }

    $local = 'msDFSR-LocalSettings', 'msDFSR-Subscriber', 'msDFSR-Subscription'
    $missing = [System.Collections.Generic.List[string]]::new()
    $controllers = if ($PSBoundParameters.ContainsKey('Controller')) { @($Controller) }
    else {
        @(Get-MtAnssiAdDomainController -Computer $Computer -DomainController $DomainController)
    }
    foreach ($controller in $controllers) {
        $dn = [string]$controller.Computer.DistinguishedName
        $below = @(Search-MtAnssiAdObjectSecurity -Evidence $Evidence -SearchBase $dn `
                -Scope Subtree)
        $setting = "CN=DFSR-LocalSettings,$dn"
        $volume = "CN=Domain System Volume,$setting"
        $sysvol = @(Select-MtAnssiAdObjectOfClass -Object $below -Class $local -Below $setting |
                Where-Object {
                    $_.DistinguishedName -eq $volume -or (Test-MtAnssiAdDnBelow `
                            -DistinguishedName $_.DistinguishedName -ContainerDn $volume) })
        if (@($sysvol | Where-Object { $_.DistinguishedName -ne $volume }).Count -eq 0) {
            $missing.Add($dn)
        }
        $objects.AddRange([object[]]@($below | Where-Object { $_.DistinguishedName -eq $setting }))
        $objects.AddRange([object[]]$sysvol)
    }

    return [pscustomobject]@{
        Object                    = $objects.ToArray()
        ReplicationGroupFound     = $group.Count -gt 0
        ControllerWithoutSettings = $missing.ToArray()
    }
}
