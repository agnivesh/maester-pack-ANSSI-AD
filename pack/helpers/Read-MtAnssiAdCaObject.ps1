function Read-MtAnssiAdCaObject {
    <#
    .SYNOPSIS
    Reads the objects that hold CA certificates with the pack's own search, or says why not.

    .DESCRIPTION
    Searches CN=Services of the configuration partition for the certificationAuthority and
    pKIEnrollmentService objects. That search misses an object that hides its class, so a second
    one reads every object below CN=Public Key Services, where Windows keeps the CA certificates.
    It does not read all of CN=Services, which can hold the whole configuration of Exchange.

    Returns Row, the objects of these classes and those that hide their class but show a
    cACertificate value; HiddenCount, the other objects below CN=Public Key Services that hide
    their class, without those below CN=Certificate Templates, where administrators often remove
    the read right of ordinary accounts; Note, how the objects were read, after the limit of the
    search; and Reason, the sentence to skip the test with, $null when the rows can be judged.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $read = Read-MtAnssiAdCaObject -State $adState

    Returns the objects in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Row = @(); HiddenCount = 0; Note = ''; Reason = $null }
    $services = "CN=Services,$($State.RootDSE.ConfigurationNamingContext)"
    $pks = "CN=Public Key Services,$services"
    $search = @{
        State           = $State
        Subject         = 'objects that hold CA certificates'
        Class           = 'certificationAuthority', 'pKIEnrollmentService'
        Attribute       = 'objectClass'
        BinaryAttribute = 'cACertificate'
    }
    $byClass = Read-MtAnssiAdObject @search -SearchBase $services `
        -Filter '(|(objectClass=certificationAuthority)(objectClass=pKIEnrollmentService))'
    $result.Reason = $byClass.Reason
    if ($result.Reason) { return $result }
    $below = Read-MtAnssiAdObject @search -SearchBase $pks
    $result.Reason = $below.Reason
    if ($result.Reason) { return $result }

    $shown = @($below.Hidden | Where-Object { $_.Attribute.ContainsKey('cACertificate') })
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $result.Row = @(@($below.Row) + $shown + @($byClass.Row) |
            Where-Object { $seen.Add($_.DistinguishedName) })
    $result.HiddenCount = @($below.Hidden | Where-Object {
            -not $_.Attribute.ContainsKey('cACertificate') -and
            -not (Test-MtAnssiAdDnBelow -DistinguishedName $_.DistinguishedName `
                    -ContainerDn "CN=Certificate Templates,$pks")
        }).Count
    $result.Note = 'An object that hides its class goes unnoticed outside CN=Public Key ' +
    'Services, and below its CN=Certificate Templates when it hides its certificates too. ' +
    (Format-MtAnssiAdReadNote `
            -Subject "The objects that hold CA certificates ($($result.Row.Count))" `
            -Context (Get-MtAnssiAdReadContext -State $State))
    return $result
}
