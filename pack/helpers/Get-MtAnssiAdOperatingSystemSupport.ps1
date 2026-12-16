function Get-MtAnssiAdOperatingSystemSupport {
    <#
    .SYNOPSIS
    Returns the end of support of a Windows operating system.

    .DESCRIPTION
    Matches the operating system text of a computer account against a table of Windows versions
    and returns the version name and the last day on which Microsoft publishes security updates
    for it without a paid Extended Security Updates program. The dates are the end of extended
    support of the Microsoft Lifecycle pages, as calendar dates in US Pacific Time.

    Semi-Annual Channel releases have no year in their name (Windows Server Standard or Windows
    Server Datacenter); the last of them reached its end of servicing on 2022-08-09. Annual
    Channel 23H2 has the name of Windows Server 2022 and is told apart by its build, 25398.

    Returns null when the operating system is empty or is not in the table.

    .PARAMETER OperatingSystem
    The operatingSystem attribute of the computer account, for example Windows Server 2016 Standard.

    .PARAMETER OperatingSystemVersion
    The operatingSystemVersion attribute of the computer account, for example 10.0 (25398).

    .EXAMPLE
    Get-MtAnssiAdOperatingSystemSupport -OperatingSystem 'Windows Server 2012 R2 Standard'

    Returns Name 'Windows Server 2012 R2' and EndOfSupport 2023-10-10.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $OperatingSystem,

        [AllowNull()]
        [AllowEmptyString()]
        [string] $OperatingSystemVersion
    )

    # Source: https://learn.microsoft.com/lifecycle/products/ (extended end date of each product).
    # The R2 rows come first so that the plain version does not match them. The leading commas
    # keep each row an array instead of letting the outer array flatten it. A third item is the
    # name returned when it differs from the text matched.
    $table = @(
        ,@('Windows NT', '2004-12-31')
        ,@('Windows 2000', '2010-07-13')
        ,@('Windows Server 2003', '2015-07-14')
        ,@('Windows Server 2008 R2', '2020-01-14')
        ,@('Windows Server 2008', '2020-01-14')
        ,@('Windows Small Business Server 2011', '2020-01-14')
        ,@('Windows Small Business Server 2008', '2020-01-14')
        ,@('Windows Small Business Server', '2015-07-14')
        ,@('Windows Server 2012 R2', '2023-10-10')
        ,@('Windows Server 2012', '2023-10-10')
        ,@('Windows Server 2016', '2027-01-12')
        ,@('Windows Server 2019', '2029-01-09')
        ,@('Windows Server 2022', '2031-10-14')
        ,@('Windows Server 2025', '2034-11-14')
        # https://learn.microsoft.com/lifecycle/announcements/windows-server-20h2-retiring
        ,@('Windows Server Standard', '2022-08-09', 'Windows Server Semi-Annual Channel')
        ,@('Windows Server Datacenter', '2022-08-09', 'Windows Server Semi-Annual Channel')
    )
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture

    # Annual Channel 23H2 ended on 2025-10-24:
    # https://learn.microsoft.com/lifecycle/end-of-support/end-of-support-2025
    # Its build number comes from third-party code: Microsoft lists only the display version.
    if ($OperatingSystemVersion -match '(?<!\d)25398(?!\d)') {
        return [PSCustomObject]@{
            Name         = 'Windows Server Annual Channel 23H2'
            EndOfSupport = [datetime]::ParseExact('2025-10-24', 'yyyy-MM-dd', $invariant)
        }
    }

    # Older versions store the trademark, as in "Windows Server(R) 2008 Standard".
    $trademarks = '\(R\)|{0}|{1}' -f [char]0x00AE, [char]0x2122
    $text = $OperatingSystem -replace $trademarks, ''
    $text = ($text -replace '\s+', ' ').Trim()

    foreach ($row in $table) {
        if ($text -match ('^' + [regex]::Escape($row[0]))) {
            $name = $row[0]
            if ($row.Count -gt 2) { $name = $row[2] }
            return [PSCustomObject]@{
                Name         = $name
                EndOfSupport = [datetime]::ParseExact($row[1], 'yyyy-MM-dd', $invariant)
            }
        }
    }

    return $null
}
