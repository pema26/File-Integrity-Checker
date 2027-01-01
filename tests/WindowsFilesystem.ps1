param(
    [Parameter(Mandatory)][string] $Checker,
    [Parameter(Mandatory)][ValidateSet('Junction', 'DeniedDirectory', 'MixedVerification')]
    [string] $Scenario
)

$ErrorActionPreference = 'Stop'

function Invoke-Checker([int] $ExpectedExit, [string[]] $Arguments) {
    $output = & $Checker @Arguments
    $code = $LASTEXITCODE
    if ($code -ne $ExpectedExit) {
        throw "Expected exit $ExpectedExit, got $code for $Arguments"
    }
    return ($output -join "`n")
}

function Assert-Output([string] $Output, [string] $Pattern) {
    if ($Output -cnotmatch $Pattern) {
        throw "Expected pattern $Pattern in output:`n$Output"
    }
}

function Test-Junction {
    $target = Join-Path $scratch 'outside'
    $link = Join-Path $root 'junction'
    [void][IO.Directory]::CreateDirectory($target)
    [IO.File]::WriteAllText((Join-Path $target 'outside.txt'), 'outside')
    [IO.File]::WriteAllText((Join-Path $root 'visible.txt'), 'inside')
    [void](New-Item -ItemType Junction -Path $link -Value $target)
    try {
        $listing = Invoke-Checker 0 @('--list', $root)
        if ($listing -cne 'visible.txt') {
            throw "Unexpected listing: $listing"
        }
        $null = Invoke-Checker 1 @('--list', "$link\.")
        $null = Invoke-Checker 1 @('--list', "$link\")
        $snapshot = Invoke-Checker 0 @('snapshot', $root, '--manifest', $manifest)
        Assert-Output $snapshot 'Files recorded: 1$'
        $report = Invoke-Checker 0 @('verify', $root, '--manifest', $manifest)
        Assert-Output $report '\[UNCHANGED\] visible.txt'
    } finally {
        # Remove the junction itself before cleaning either directory.
        [IO.Directory]::Delete($link)
    }
}

function Test-DeniedDirectory {
    $blocked = Join-Path $root 'blocked'
    $child = Join-Path $blocked 'nested'
    $visible = Join-Path $root 'visible.txt'
    [void][IO.Directory]::CreateDirectory($child)
    [IO.File]::WriteAllText((Join-Path $child 'record.txt'), 'abc')
    [IO.File]::WriteAllText($visible, 'abc')
    $null = Invoke-Checker 0 @('snapshot', $root, '--manifest', $manifest)
    [IO.File]::WriteAllText($visible, 'xyz')

    # Deny listing only on the fixture directory and remove that exact rule afterwards.
    $directory = [IO.DirectoryInfo]::new($blocked)
    $restricted = $directory.GetAccessControl()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $identity, [Security.AccessControl.FileSystemRights]::ListDirectory, 'Deny')
    $restricted.AddAccessRule($rule)
    $directory.SetAccessControl($restricted)
    try {
        try {
            [void][IO.Directory]::GetFileSystemEntries($blocked)
            throw 'The fixture directory is still readable'
        } catch [UnauthorizedAccessException] {
            # Confirm the denial independently of the checker.
        }
        $report = Invoke-Checker 1 @('verify', $root, '--manifest', $manifest)
        Assert-Output $report '\[ERROR\] blocked: .*could not scan'
        Assert-Output $report '\[ERROR\] blocked/nested/record.txt: .*could not scan'
        Assert-Output $report '\[MODIFIED\] visible.txt'
        Assert-Output $report "Modified: 1`nDeleted: 0`nNew: 0`nErrors: 2$"
        $incomplete = Join-Path $scratch 'incomplete.manifest'
        $null = Invoke-Checker 1 @('snapshot', $root, '--manifest', $incomplete)
        if ([IO.File]::Exists($incomplete)) {
            throw 'Snapshot creation left a partial baseline'
        }
    } finally {
        $restricted.RemoveAccessRuleSpecific($rule)
        $directory.SetAccessControl($restricted)
    }
    $report = Invoke-Checker 3 @('verify', $root, '--manifest', $manifest)
    Assert-Output $report '\[UNCHANGED\] blocked/nested/record.txt'
}

function Test-MixedVerification {
    $key = Join-Path $scratch 'test.key'
    $locked = Join-Path $root 'locked.txt'
    $changed = Join-Path $root 'changed.txt'
    [IO.File]::WriteAllText($locked, 'abc')
    [IO.File]::WriteAllText($changed, 'abc')
    $null = Invoke-Checker 0 @('keygen', '--key-file', $key)
    $options = @($root, '--manifest', $manifest, '--key-file', $key)
    $null = Invoke-Checker 0 (@('snapshot') + $options)
    $before = [IO.File]::ReadAllBytes($manifest)
    [IO.File]::WriteAllText($changed, 'xyz')
    $handle = [IO.File]::Open($locked, 'Open', 'Read', 'None')
    try {
        $report = Invoke-Checker 1 (@('verify') + $options)
        Assert-Output $report '^Baseline authentication: passed \(v2\)'
        Assert-Output $report '\[ERROR\] locked.txt: .*could not hash'
        Assert-Output $report '\[MODIFIED\] changed.txt'
        Assert-Output $report "Unchanged: 0`nModified: 1`nDeleted: 0`nNew: 0`nErrors: 1$"
    } finally {
        $handle.Dispose()
    }
    $report = Invoke-Checker 3 (@('verify') + $options)
    Assert-Output $report '\[UNCHANGED\] locked.txt'
    # Compare the exact bytes without relying on a PowerShell hashing module.
    $after = [IO.File]::ReadAllBytes($manifest)
    $comparer = [Collections.StructuralComparisons]::StructuralEqualityComparer
    if (-not $comparer.Equals($before, $after)) {
        throw 'Verification changed the authenticated baseline'
    }
}

$build = (Get-Location).ProviderPath
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($build)).DriveFormat -ne 'NTFS') {
    Write-Output 'SKIP: Windows filesystem fixtures require NTFS'
    exit 0
}
$scratch = Join-Path $build ("filesystem-" + [guid]::NewGuid().ToString('N'))
$root = Join-Path $scratch 'source'
$manifest = Join-Path $scratch 'baseline.manifest'
[void][IO.Directory]::CreateDirectory($root)
try {
    switch ($Scenario) {
        'Junction' { Test-Junction }
        'DeniedDirectory' { Test-DeniedDirectory }
        'MixedVerification' { Test-MixedVerification }
    }
} finally {
    # Only clean known fixture paths. Never recursively follow a directory link.
    foreach ($relative in @('source\blocked\nested\record.txt', 'source\visible.txt',
                            'source\changed.txt', 'source\locked.txt', 'outside\outside.txt',
                            'baseline.manifest', 'incomplete.manifest', 'test.key')) {
        $file = Join-Path $scratch $relative
        if ([IO.File]::Exists($file)) {
            [IO.File]::Delete($file)
        }
    }
    foreach ($relative in @('source\blocked\nested', 'source\blocked', 'source', 'outside')) {
        $folder = Join-Path $scratch $relative
        if ([IO.Directory]::Exists($folder)) {
            [IO.Directory]::Delete($folder)
        }
    }
    [IO.Directory]::Delete($scratch)
}
