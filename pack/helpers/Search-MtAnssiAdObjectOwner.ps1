function Search-MtAnssiAdObjectOwner {
    <#
    .SYNOPSIS
    Reads the owner of the users, groups, organizational units and GPOs of the domain.

    .DESCRIPTION
    Runs one paged search with Search-MtAnssiAdLdap under the domain naming context, with the SD
    flags control set to the owner alone (1), and keeps the users (computers and managed service
    accounts included), groups, organizational units and GPOs. The filter is (objectClass=*),
    which is true for every object (MS-ADTS 3.1.1.3.1.3.1): a filter on the class misses an
    object that hides its objectClass from the identity that reads (3.1.1.4.3). Such an object is
    returned with ClassHidden set when it may be one of these (Test-MtAnssiAdHiddenClassRelevant).

    Returns Object and BitLockerCount, the number of objects that hide their class and were left
    out for their name (Select-MtAnssiAdOwnedRow). Each object comes through
    ConvertFrom-MtAnssiAdSecurityRow -OwnerOnly, with ClassHidden and two more values: Sid
    (objectSid, so an owner can be named from the objects read) and Created (whenCreated in UTC,
    $null when it was not read). An object whose owner was not read has a Problem. Throws when the
    search fails.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Search-MtAnssiAdObjectOwner -Evidence $adState.ProtocolEvidence

    Returns in Object one entry per user, computer, group, organizational unit and GPO.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $rows = Search-MtAnssiAdLdap -Evidence $Evidence -Filter '(objectClass=*)' `
        -Attribute 'name', 'objectClass', 'whenCreated' `
        -BinaryAttribute 'nTSecurityDescriptor', 'objectSid' -SecurityDescriptorFlags 1
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $wanted = Select-MtAnssiAdOwnedRow -Row @($rows) -DomainDn $Evidence.DefaultNamingContext
    $objects = foreach ($row in $wanted.Row) {
        $object = ConvertFrom-MtAnssiAdSecurityRow -Row $row -OwnerOnly
        $created = $null
        $text = [string]@($row.Attribute['whenCreated'])[0]
        $parsed = [datetime]::MinValue
        if ($text -match '^(\d{14})' -and
            [datetime]::TryParseExact($Matches[1], 'yyyyMMddHHmmss', $invariant, $styles,
                [ref]$parsed)) { $created = $parsed }
        $sid = ConvertFrom-MtAnssiAdSidByte -Byte @($row.Attribute['objectSid'])[0]
        $object | Add-Member -NotePropertyName Sid -NotePropertyValue $sid
        $object | Add-Member -NotePropertyName Created -NotePropertyValue $created
        $object | Add-Member -NotePropertyName ClassHidden -NotePropertyValue (
            $object.ObjectClass.Count -eq 0)
        $object
    }
    return [pscustomobject]@{
        Object = @($objects); BitLockerCount = $wanted.BitLockerCount
    }
}
