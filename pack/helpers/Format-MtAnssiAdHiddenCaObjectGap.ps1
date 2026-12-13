function Format-MtAnssiAdHiddenCaObjectGap {
    <#
    .SYNOPSIS
    Says how many objects that hide their class may hold a CA certificate, and how many were left
    out.

    .DESCRIPTION
    Windows reads the CA certificates of the forest below CN=Public Key Services: an object there
    that hides its class may be one of them. Returns in Gap the sentence that must keep the check
    from passing, and in Note the number of the objects left out. Both are empty when there are
    none. Left out are the objects that hide their class:

    - elsewhere below CN=Services. By default Windows hides the root keys of the Group Key
      Distribution Service there from ordinary accounts;
    - below CN=Certificate Templates. Administrators often remove the read right of ordinary
      accounts on a template.

    .PARAMETER Object
    The objects below CN=Services returned without objectClass.

    .PARAMETER ServicesDn
    The distinguished name of CN=Services in the configuration partition.

    .EXAMPLE
    Format-MtAnssiAdHiddenCaObjectGap -Object $read.Hidden -ServicesDn $services

    Returns the sentences for the result in Gap and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string] $ServicesDn
    )

    $pks = "CN=Public Key Services,$ServicesDn"
    $relevant = @($Object | Where-Object {
            $dn = $_.DistinguishedName
            (Test-MtAnssiAdDnBelow -DistinguishedName $dn -ContainerDn $pks) -and
            -not (Test-MtAnssiAdDnBelow -DistinguishedName $dn `
                    -ContainerDn "CN=Certificate Templates,$pks")
        })
    $leftOut = $Object.Count - $relevant.Count
    $note = ''
    if ($leftOut -gt 0) {
        $note = "Left out: $leftOut objects below CN=Services that hide their class, outside " +
        'CN=Public Key Services or below its CN=Certificate Templates, where Windows does not ' +
        'look for CA certificates. '
    }
    return [pscustomobject]@{
        Gap  = Format-MtAnssiAdHiddenClassGap -Count $relevant.Count `
            -Kind 'objects that hold CA certificates'
        Note = $note
    }
}
