function Read-MtAnssiAdKeyCredentialTarget {
    <#
    .SYNOPSIS
    Reads user, computer and domain controller permissions for MP.ANSSI.116.

    .DESCRIPTION
    Performs one subtree search for user and computer objects, then calls
    Read-MtAnssiAdPermission only for any expected target DNs not returned by the search. Sets
    Reason when Read-MtAnssiAdPermission fails or when State.Users or State.Computers is null.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Base
    The distinguished name of the domain root.

    .EXAMPLE
    Read-MtAnssiAdKeyCredentialTarget -State $adState -Context $context -Base $base

    Returns Target and Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [string] $Base
    )

    $filter = '(|(objectClass=user)(objectClass=computer))'
    $found = @(Search-MtAnssiAdObjectSecurity -Evidence $State.ProtocolEvidence `
            -SearchBase $Base -Scope Subtree -Filter $filter)
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $found) { $null = $seen.Add([string]$item.DistinguishedName) }
    $expected = @($Context.Privileged.Account | ForEach-Object { [string]$_.DistinguishedName })
    if ($null -ne $State.Users) {
        $expected += @($State.Users | ForEach-Object { [string]$_.DistinguishedName })
    }
    if ($null -ne $State.Computers) {
        $expected += @($State.Computers | ForEach-Object { [string]$_.DistinguishedName })
    }
    $expected += @(Get-MtAnssiAdUnseenController -State $State -DomainDn $Base)
    $missing = @($expected | Where-Object { $_ -and -not $seen.Contains($_) } | Sort-Object -Unique)
    $reason = ''
    if ($missing.Count -gt 0) {
        $extra = Read-MtAnssiAdPermission -State $State `
            -Subject 'The permissions of the accounts and domain controllers' `
            -DistinguishedName $missing
        $found += @($extra.Object)
        if ($extra.Reason) { $reason = $extra.Reason }
    }
    if ($null -eq $State.Users -or $null -eq $State.Computers) {
        $gapNote = 'The user or computer account collection was unavailable.'
        $reason = if ($reason) { "$reason $gapNote" } else { $gapNote }
    }
    return [pscustomobject]@{ Target = $found; Reason = $reason }
}

function Read-MtAnssiAdKeyCredentialAclObject {
    <#
    .SYNOPSIS
    Reads the owner and permissions of containers, accounts and domain controllers for MP.ANSSI.116.

    .DESCRIPTION
    Runs a subtree search of the domain naming context for domainDNS, organizationalUnit and
    container objects (excluding groupPolicyContainer, which holds no user or computer accounts),
    a second search for objects that hide their class, and Read-MtAnssiAdPermission on the
    user accounts, computer accounts, privileged accounts and domain controllers. Returns
    Container, Target, Hidden, Note and Reason.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    $read = Read-MtAnssiAdKeyCredentialAclObject -State $adState -Context $context

    Returns the containers, privileged targets and hidden-class count.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [object] $Context
    )

    $result = [pscustomobject]@{
        Container = @(); Target = @(); Hidden = 0; Note = ''; Reason = ''
    }
    $read = Get-MtAnssiAdReadContext -State $State
    $subject = 'The permissions of the containers, accounts and domain controllers'
    $result.Note = (Format-MtAnssiAdReadNote -Context $read -Subject $subject) +
    ' Group policy containers and CN=MicrosoftDNS,CN=System, which hold no accounts, are not ' +
    'read.'
    $base = [string]$Context.NamingContext.Domain
    $dnsDn = "CN=MicrosoftDNS,CN=System,$base"
    $containerFilter = '(&(|(objectClass=domainDNS)(objectClass=organizationalUnit)' +
    '(objectClass=container)(objectClass=builtinDomain))(!(objectClass=groupPolicyContainer)))'
    $hiddenFilter = '(&(!(objectClass=user))(!(objectClass=group))' +
    '(!(objectClass=foreignSecurityPrincipal))(!(objectClass=domainDNS))' +
    '(!(objectClass=organizationalUnit))(!(objectClass=container))' +
    '(!(objectClass=builtinDomain)))'
    try {
        $evidence = $State.ProtocolEvidence
        $result.Container = @(Search-MtAnssiAdObjectSecurity -Evidence $evidence `
                -SearchBase $base -Scope Subtree -Filter $containerFilter | Where-Object {
                    $dn = [string]$_.DistinguishedName
                    $dn -ne $dnsDn -and -not $dn.EndsWith(",$dnsDn", 'OrdinalIgnoreCase')
                })
        $hasRoot = @($result.Container | Where-Object {
                [string]$_.DistinguishedName -eq $base }).Count -gt 0
        if (-not $hasRoot) {
            $result.Reason = "The domain root $base was not returned by the container search. " +
            "$($read.SafeIdentity) may lack read access.$($read.CredentialNote)"
            return $result
        }
        $emptySet = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::OrdinalIgnoreCase)
        $blind = @(Search-MtAnssiAdLdap -Evidence $evidence -SearchBase $base `
                -Filter $hiddenFilter -Attribute 'objectClass' | Where-Object {
                    @($_.Attribute['objectClass'] | Where-Object { $_ }).Count -eq 0 -and
                    (Test-MtAnssiAdHiddenClassRelevant -DistinguishedName $_.DistinguishedName `
                            -DomainDn $base -ComputerDn $emptySet)
                })
        $result.Hidden = $blind.Count
        $targetRead = Read-MtAnssiAdKeyCredentialTarget -State $State -Context $Context -Base $base
        $result.Target = @($targetRead.Target)
        if ($targetRead.Reason) {
            $result.Reason = $targetRead.Reason
            return $result
        }
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -ErrorRecord $_ `
                -SafeIdentity $read.SafeIdentity -Subject $subject) + $read.CredentialNote
    }
    return $result
}

function ConvertTo-MtAnssiAdProjectedAce {
    <#
    .SYNOPSIS
    Adapts container ACEs for projection to organizationalUnit.

    .DESCRIPTION
    Strips ACEs whose ObjectType is organizationalUnit and rewrites container and
    builtinDomain class GUIDs in ObjectType and InheritedObjectType to the organizationalUnit
    GUID, preserving empty arrays without unwrapping to $null.

    .PARAMETER Ace
    The ACE array from an object descriptor, or $null if unreadable.

    .PARAMETER ContainerGuid
    The schemaIDGUIDs of the container and builtinDomain classes.

    .PARAMETER OuGuid
    The schemaIDGUID of the organizationalUnit class.

    .EXAMPLE
    ConvertTo-MtAnssiAdProjectedAce -Ace $item.Ace -ContainerGuid $cGuid -OuGuid $ouGuid

    Returns the adapted ACE array, or $null when Ace is $null.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [object[]] $Ace,
        [Parameter(Mandatory)] [string[]] $ContainerGuid,
        [Parameter(Mandatory)] [string] $OuGuid
    )

    if ($null -eq $Ace) { return $null }
    $kept = @(foreach ($entry in $Ace) {
            if ($entry.ObjectType -eq $OuGuid) {
                continue
            }
            $copy = $entry.PSObject.Copy()
            if ($copy.ObjectType -in $ContainerGuid) { $copy.ObjectType = $OuGuid }
            if ($copy.InheritedObjectType -in $ContainerGuid) {
                $copy.InheritedObjectType = $OuGuid
            }
            $copy
        })
    return , $kept
}

function ConvertTo-MtAnssiAdKeyCredentialContainer {
    <#
    .SYNOPSIS
    Projects container objects so inheritance to user and computer classes is evaluated.

    .DESCRIPTION
    Get-MtAnssiAdCarriedClass intentionally excludes the container class. For objects of class
    container (including subclasses) or builtinDomain, returns a shallow copy with ObjectClass
    set to organizationalUnit after stripping ACEs scoped to organizationalUnit and rewriting
    container class GUIDs to organizationalUnit, so inheritable and object-specific permissions
    are evaluated uniformly.

    .PARAMETER Container
    The container objects returned by Read-MtAnssiAdKeyCredentialAclObject.

    .EXAMPLE
    ConvertTo-MtAnssiAdKeyCredentialContainer -Container $read.Container

    Returns the container objects ready for Get-MtAnssiAdUntrustedRight.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Container
    )

    $ouGuid = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
    $containerGuids = @(
        'bf967a8b-0de6-11d0-a285-00aa003049e2'
        'bf967a81-0de6-11d0-a285-00aa003049e2'
    )
    foreach ($item in $Container) {
        $classes = @($item.ObjectClass)
        $isProjected = ($classes -contains 'container' -or $classes -contains 'builtinDomain') -and
            -not ($classes -contains 'organizationalUnit')
        if (-not $isProjected) {
            $item
            continue
        }
        $ownGuids = @($classes | Where-Object { $_ -and $_ -notin 'top', 'organizationalUnit' } |
                ForEach-Object { Get-MtAnssiAdClassGuid -ObjectClass $_ } |
                Where-Object { $_ })
        $guids = @($containerGuids + $ownGuids | Select-Object -Unique)
        $ace = ConvertTo-MtAnssiAdProjectedAce -Ace $item.Ace `
            -ContainerGuid $guids -OuGuid $ouGuid
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName
            Name              = $item.Name
            DisplayName       = [string]$item.DisplayName
            ObjectClass       = @('top', 'organizationalUnit')
            OwnerSid          = $item.OwnerSid
            Ace               = $ace
            Problem           = $item.Problem
        }
    }
}

function Test-MtAnssiAdKeyCredentialGenericWriteDenied {
    <#
    .SYNOPSIS
    Tells whether an earlier KeyCredentialLink deny cancels a GenericWrite allow ACE.

    .DESCRIPTION
    Evaluates a GenericWrite allow ACE as a WriteProperty grant on msDS-KeyCredentialLink
    against earlier deny ACEs using Test-MtAnssiAdDenied, so an attribute-specific deny
    suppresses an otherwise broad property-write grant.

    .PARAMETER Ace
    The allow ACE that matched GenericWrite.

    .PARAMETER Deny
    The deny ACEs that precede Ace in the DACL.

    .PARAMETER KeyRule
    The KeyCredentialLink rule row.

    .PARAMETER ObjectClass
    The objectClass values of the object carrying the DACL.

    .EXAMPLE
    Test-MtAnssiAdKeyCredentialGenericWriteDenied -Ace $entry -Deny $deny -KeyRule $rule `
        -ObjectClass $item.ObjectClass

    Returns $true when an earlier KeyCredentialLink deny cancels the grant.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Ace,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Deny,
        [Parameter(Mandatory)] [object] $KeyRule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $ObjectClass
    )

    $probe = $Ace.PSObject.Copy()
    $probe.Mask = [uint32]0x20
    $probe.ObjectType = '5b47d60f-6090-40b2-9f37-2a4de88f3063'
    $writeRoot = Get-MtAnssiAdWriteRoot -Ace $probe -ObjectClass $ObjectClass
    $normalizedDeny = @(foreach ($d in $Deny) {
            if (($d.Mask -band 0x50000000) -ne 0) {
                $copy = $d.PSObject.Copy()
                $copy.Mask = [uint32]($d.Mask -bor 0x20)
                $copy
            } else {
                $d
            }
        })
    return Test-MtAnssiAdDenied -Ace $probe -Deny $normalizedDeny -Rule $KeyRule `
        -ObjectClass $ObjectClass -WriteRoot $writeRoot
}

function Select-MtAnssiAdUnblockedKeyCredentialObject {
    <#
    .SYNOPSIS
    Removes GenericWrite allow ACEs cancelled by an earlier KeyCredentialLink deny.

    .DESCRIPTION
    Walks each object's DACL in order and drops any allow ACE whose matched rule is
    GenericWrite when Test-MtAnssiAdKeyCredentialGenericWriteDenied returns $true. Higher
    rights such as GenericAll, WriteDacl and WriteOwner remain untouched.

    .PARAMETER Object
    The directory objects to filter.

    .PARAMETER Rule
    The ACE rules used to evaluate the objects.

    .EXAMPLE
    Select-MtAnssiAdUnblockedKeyCredentialObject -Object $targets -Rule $targetRule

    Returns shallow copies of the objects with denied GenericWrite ACEs removed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Object,
        [Parameter(Mandatory)] [object[]] $Rule
    )

    $keyRule = @($Rule | Where-Object { $_.Control -eq 'KeyCredentialLink' })[0]
    foreach ($item in $Object) {
        if ($null -eq $item.Ace -or $null -eq $keyRule) {
            $item
            continue
        }
        $deny = [System.Collections.Generic.List[object]]::new()
        $kept = @(foreach ($entry in $item.Ace) {
                if ($entry.Type -eq 'Deny') {
                    $deny.Add($entry)
                    $entry
                    continue
                }
                if ($entry.Type -eq 'Allow') {
                    $denyArr = $deny.ToArray()
                    $matched = Select-MtAnssiAdAceControl -Ace $entry -Deny $denyArr `
                        -Rule $Rule -ObjectClass $item.ObjectClass
                    if ($null -ne $matched -and $matched.Control -eq 'GenericWrite' -and
                        (Test-MtAnssiAdKeyCredentialGenericWriteDenied -Ace $entry `
                            -Deny $denyArr -KeyRule $keyRule -ObjectClass $item.ObjectClass)) {
                        continue
                    }
                }
                $entry
            })
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName
            Name              = $item.Name
            DisplayName       = [string]$item.DisplayName
            ObjectClass       = $item.ObjectClass
            OwnerSid          = $item.OwnerSid
            Ace               = $kept
            Problem           = $item.Problem
        }
    }
}

function ConvertTo-MtAnssiAdNoPropagateContainer {
    <#
    .SYNOPSIS
    Extracts no-propagate child-inheritable ACEs on containers for immediate account evaluation.

    .DESCRIPTION
    SecurityDescriptor.ps1 skips ACEs with ReachesChildren=$true and Inherits=$false
    (NO_PROPAGATE_INHERIT_ACE, e.g. Flags=0x0E). Returns synthetic container copies holding only
    those allow ACEs (plus ReachesChildren deny ACEs) with Inherits=$true so immediate child
    user and computer account delegations are evaluated without affecting grandchild containers.

    .PARAMETER Container
    The projected container objects.

    .PARAMETER ContainerRule
    The container rules used to avoid duplicating non-inherit-only container grants.

    .EXAMPLE
    ConvertTo-MtAnssiAdNoPropagateContainer -Container $containers -ContainerRule $containerRule

    Returns synthetic containers for immediate-child evaluation.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Container,
        [Parameter(Mandatory)] [object[]] $ContainerRule
    )

    foreach ($item in $Container) {
        if ($null -eq $item.Ace) { continue }
        $hasNoProp = @($item.Ace | Where-Object {
                $_.Type -eq 'Allow' -and $_.ReachesChildren -and -not $_.Inherits
            }).Count -gt 0
        if (-not $hasNoProp) { continue }
        $deny = [System.Collections.Generic.List[object]]::new()
        $kept = [System.Collections.Generic.List[object]]::new()
        foreach ($entry in $item.Ace) {
            if ($entry.Type -eq 'Deny') {
                $deny.Add($entry)
                if ($entry.ReachesChildren) {
                    $copy = $entry.PSObject.Copy()
                    $copy.Inherits = $true
                    $kept.Add($copy)
                }
                continue
            }
            if ($entry.Type -ne 'Allow' -or -not $entry.ReachesChildren -or $entry.Inherits) {
                continue
            }
            $isContainerMatch = -not $entry.InheritOnly -and $null -ne (
                Select-MtAnssiAdAceControl -Ace $entry -Deny $deny.ToArray() `
                    -Rule $ContainerRule -ObjectClass $item.ObjectClass)
            if ($entry.InheritOnly -or -not $isContainerMatch) {
                $copy = $entry.PSObject.Copy()
                $copy.Inherits = $true
                $kept.Add($copy)
            }
        }
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName
            Name              = $item.Name
            DisplayName       = [string]$item.DisplayName
            ObjectClass       = $item.ObjectClass
            OwnerSid          = 'S-1-5-18'
            Ace               = $kept.ToArray()
            Problem           = $item.Problem
        }
    }
}

function Get-MtAnssiAdKeyCredentialAclFinding {
    <#
    .SYNOPSIS
    Finds untrusted principals with write access to msDS-KeyCredentialLink.

    .DESCRIPTION
    Evaluates GenericAll, WriteDacl, WriteOwner, GenericWrite and KeyCredentialLink on the
    containers and account/DC targets returned by Read-MtAnssiAdKeyCredentialAclObject. On
    containers, GenericWrite and KeyCredentialLink are scoped to descendant user and computer
    classes, while GenericAll, WriteDacl and WriteOwner are scoped to containers and descendant
    user, computer and organizationalUnit classes so group-only delegations are excluded.
    Also evaluates no-propagate inherit-only grants reaching immediate child accounts, and
    honours earlier KeyCredentialLink denies against broad property-write grants. Merges
    inherited rows at their origin.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Read
    The result of Read-MtAnssiAdKeyCredentialAclObject.

    .EXAMPLE
    Get-MtAnssiAdKeyCredentialAclFinding -Context $context -Read $read

    Returns the merged findings for Write-MtAnssiAdPermissionVerdict.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [object] $Read
    )

    $accountClass = Get-MtAnssiAdClassSet -Name 'user', 'computer'
    $containerClass = Get-MtAnssiAdClassSet -Name 'domainDNS', 'organizationalUnit',
        'user', 'computer'
    $wanted = 'GenericAll', 'WriteDacl', 'WriteOwner', 'GenericWrite', 'KeyCredentialLink'
    $targetRule = @(Get-MtAnssiAdAceRule | Where-Object { $_.Control -in $wanted })
    $containerRule = @(foreach ($row in $targetRule) {
            if ($row.Control -in 'GenericWrite', 'KeyCredentialLink') {
                $class = $accountClass
            } else {
                $class = $containerClass
            }
            [PSCustomObject]@{
                Control    = $row.Control
                Level      = $row.Level
                Mask       = $row.Mask
                ObjectType = $row.ObjectType
                Class      = $class
                IgnoreType = $row.IgnoreType
            }
        })
    $noPropRule = @(foreach ($row in $targetRule) {
            [PSCustomObject]@{
                Control    = $row.Control
                Level      = $row.Level
                Mask       = $row.Mask
                ObjectType = $row.ObjectType
                Class      = $accountClass
                IgnoreType = $row.IgnoreType
            }
        })
    $containers = @(ConvertTo-MtAnssiAdKeyCredentialContainer -Container $Read.Container)
    $filteredContainers = @(Select-MtAnssiAdUnblockedKeyCredentialObject `
            -Object $containers -Rule $containerRule)
    $noProp = @(ConvertTo-MtAnssiAdNoPropagateContainer -Container $containers `
            -ContainerRule $containerRule)
    $filteredNoProp = @(Select-MtAnssiAdUnblockedKeyCredentialObject `
            -Object $noProp -Rule $noPropRule)
    $filteredTargets = @(Select-MtAnssiAdUnblockedKeyCredentialObject `
            -Object $Read.Target -Rule $targetRule)
    $found = @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $filteredContainers `
            -Rule $containerRule -Level 2) +
    @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $filteredNoProp `
            -Rule $noPropRule -Level 2) +
    @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $filteredTargets `
            -Rule $targetRule -Level 2)
    return @(Merge-MtAnssiAdInheritedRight -Row $found)
}
