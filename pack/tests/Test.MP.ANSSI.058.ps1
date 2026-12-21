function Test-MtAnssiAdObjectOwner {
    <#
    .SYNOPSIS
    ANSSI-AD-058: Objects of the domain should be owned by Domain Admins, Enterprise Admins,
    Administrators or SYSTEM.

    .DESCRIPTION
    Fails when a user, computer, managed service account, group, organizational unit or GPO
    created more than 7 days ago is owned by anyone other than Domain Admins (RID 512),
    Enterprise Admins (RID 519 of the forest root domain), Administrators (S-1-5-32-544) or
    SYSTEM (S-1-5-18). The owner of an object can always rewrite its permissions. As ANSSI does,
    it leaves out the Exchange health mailboxes: objects named HealthMailbox and 32 hexadecimal
    digits directly in CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects.

    Maester does not collect owners, so the pack reads them itself with the SD flags control set
    to the owner alone, on the domain controller and with the TLS mode of Maester's connection,
    as the identity running Maester; the result names that identity. An object whose owner could
    not be read is not assessed: the test is skipped when it finds no other problem. It is skipped
    too when it finds none in List Object mode, which can hide objects from the search.

    Corresponds to the ANSSI Active Directory checkpoint vuln_owner.

    .EXAMPLE
    Test-MtAnssiAdObjectOwner

    Returns $true when every object has an expected owner, $false when one has not, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.058.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.058',
        Title = 'Objects should be owned only by the domain administrators or SYSTEM',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'access-control',
        ResourceType = 'Permission',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1222.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdObjectOwner'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Trusts', 'Configuration')
    $now = (Get-Date).ToUniversalTime()
    $read = Read-MtAnssiAdObjectOwner -State $adState -Now $now
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $findings = @(Get-MtAnssiAdOwnerFinding -Object $read.Object -DomainSid $read.DomainSid `
            -ForestRootSid ([string]$read.ForestRootSid) -Now $now)
    $wrongCount = ($findings | Measure-Object -Property ObjectCount -Sum).Sum
    Write-Verbose "Objects: $(@($read.Object).Count), unexpected owners: $($findings.Count)"

    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $limit = Get-MtAnssiAdListContentsLimit
    $note = "$($listObject.Gap) $limit $($read.Note) $($listObject.Note)".Trim()
    if ($findings.Count -eq 0 -and ($read.Unread.Count -gt 0 -or $listObject.Gap)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "No object read has an unexpected owner. $note")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            'None of the objects older than 7 days has an owner other than Domain Admins, ' +
            "Enterprise Admins, Administrators or SYSTEM. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $findings -Column ([ordered]@{
            'Owner'     = { $_.OwnerName }
            'Owner SID' = { $_.OwnerSid }
            'Objects'   = { $_.ObjectCount }
            'Examples'  = { $_.Example -join ', ' }
        })
    Add-MtTestResultDetail -Result (
        "$wrongCount objects older than 7 days are owned by $($findings.Count) owners other " +
        'than Domain Admins, Enterprise Admins, Administrators or SYSTEM. An empty owner name ' +
        "means the owner is not one of the objects read. $note`n`n$table")
    return $false
}
