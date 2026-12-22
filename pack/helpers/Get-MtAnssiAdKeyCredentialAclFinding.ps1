function Read-MtAnssiAdKeyCredentialAclObject {
    <#
    .SYNOPSIS
    Reads the owner and permissions of containers and privileged accounts for MP.ANSSI.116.

    .DESCRIPTION
    Runs a subtree search of the domain naming context for domainDNS, organizationalUnit and
    container objects (excluding groupPolicyContainer, which holds no user or computer accounts),
    a second search for objects that hide their class, and Read-MtAnssiAdPermission on the
    privileged accounts and domain controllers. Returns Container, Target, Hidden, Note and
    Reason.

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
    $subject = 'The permissions of the containers and privileged accounts'
    $result.Note = (Format-MtAnssiAdReadNote -Context $read -Subject $subject) +
    ' Group policy containers and CN=MicrosoftDNS,CN=System, which hold no accounts, are not ' +
    'read. Direct ACEs and owners on ordinary user and computer accounts are not read.'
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
        $targets = @($Context.Privileged.Account |
                ForEach-Object { [string]$_.DistinguishedName }) +
        @(Get-MtAnssiAdUnseenController -State $State -DomainDn $base)
        $targetRead = Read-MtAnssiAdPermission -State $State `
            -Subject 'The permissions of the privileged accounts and domain controllers' `
            -DistinguishedName @($targets | Where-Object { $_ } | Sort-Object -Unique)
        if ($targetRead.Reason) {
            $result.Target = @($targetRead.Object)
            $result.Reason = $targetRead.Reason
            return $result
        }
        $result.Target = @($targetRead.Object)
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
        $ace = ConvertTo-MtAnssiAdProjectedAce -Ace $item.Ace `
            -ContainerGuid $containerGuids -OuGuid $ouGuid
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

function Get-MtAnssiAdKeyCredentialAclFinding {
    <#
    .SYNOPSIS
    Finds untrusted principals with write access to msDS-KeyCredentialLink.

    .DESCRIPTION
    Evaluates GenericAll, WriteDacl, WriteOwner, GenericWrite and KeyCredentialLink on the
    containers and privileged targets returned by Read-MtAnssiAdKeyCredentialAclObject. On
    containers, GenericWrite and KeyCredentialLink are scoped to descendant user and computer
    classes, while GenericAll, WriteDacl and WriteOwner are scoped to containers and descendant
    user, computer and organizationalUnit classes so group-only delegations are excluded.
    Merges inherited rows at their origin.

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
    $containers = @(ConvertTo-MtAnssiAdKeyCredentialContainer -Container $Read.Container)
    $found = @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $containers `
            -Rule $containerRule -Level 2) +
    @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $Read.Target `
            -Rule $targetRule -Level 2)
    return @(Merge-MtAnssiAdInheritedRight -Row $found)
}
