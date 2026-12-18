function Read-MtAnssiAdDmsaObject {
    <#
    .SYNOPSIS
    Reads the owner and permissions of the objects that can hold a dMSA, and of the dMSAs.

    .DESCRIPTION
    Two searches of the domain with the SD flags for owner, group and DACL
    (Search-MtAnssiAdObjectSecurity), as the identity running Maester: the objects whose class is
    one of the places where the schema lets a dMSA be created (the filter names the classes, and
    objectClass holds the superclasses too, so a subclass of container is found), and the objects
    of the class msDS-DelegatedManagedServiceAccount. The searches do not read the accounts.
    Group policy containers (a subclass of container, one for each GPO) are left out of the
    first, since a domain can hold thousands of them. Each search pages by 1000 objects.

    A third search finds the objects that hide their class: a search by class does not see them.
    It asks for every object that is none of a user, a group, a foreign security principal or one
    of the places, which a reader sees without a class only when it cannot read objectClass.
    Returns Container, Dmsa, Hidden (how many came back without a class), Note and Reason. Reason
    is a sentence to skip with when a search fails; nothing is then taken for a harmless read.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Schema
    The result of Read-MtAnssiAdDmsaSchema, with Parent.

    .EXAMPLE
    $read = Read-MtAnssiAdDmsaObject -State $adState -Context $context -Schema $schema

    Returns the objects to judge.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [object] $Schema
    )

    $result = [pscustomobject]@{
        Container = @(); Dmsa = @(); Hidden = 0; Note = ''; Reason = ''
    }
    $read = Get-MtAnssiAdReadContext -State $State
    $result.Note = Format-MtAnssiAdReadNote -Context $read `
        -Subject 'The permissions of the places where a dMSA can be created and of the dMSAs'
    $result.Note += ' Group policy containers, which can be thousands and are a subclass of ' +
    'container, are not read.'
    $term = @($Schema.Parent | ForEach-Object {
            "(objectClass=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $_))" })
    $other = @('user', 'group', 'foreignSecurityPrincipal') | ForEach-Object { "(objectClass=$_)" }
    $hidden = "(&$((@($other) + $term | ForEach-Object { "(!$_)" }) -join ''))"
    $base = [string]$Context.NamingContext.Domain
    try {
        $evidence = $State.ProtocolEvidence
        $parentFilter = "(&(|$($term -join ''))(!(objectClass=groupPolicyContainer)))"
        $result.Container = @(Search-MtAnssiAdObjectSecurity -Evidence $evidence `
                -SearchBase $base -Scope Subtree -Filter $parentFilter)
        $result.Dmsa = @(Search-MtAnssiAdObjectSecurity -Evidence $evidence -SearchBase $base `
                -Scope Subtree -Filter '(objectClass=msDS-DelegatedManagedServiceAccount)')
        $blind = @(Search-MtAnssiAdLdap -Evidence $evidence -SearchBase $base -Filter $hidden `
                -Attribute 'objectClass' | Where-Object {
                    @($_.Attribute['objectClass'] | Where-Object { $_ }).Count -eq 0 })
        $result.Hidden = $blind.Count
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -ErrorRecord $_ `
                -SafeIdentity $read.SafeIdentity `
                -Subject 'The permissions of the places where a dMSA can be created') +
        $read.CredentialNote
    }
    return $result
}
