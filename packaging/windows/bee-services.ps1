param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('stop', 'start', 'uninstall')]
    [string]$Action,
    [Parameter(Mandatory = $true)]
    [string]$Exe,
    [string]$StateFile
)

$ErrorActionPreference = 'Stop'
$exePath = [IO.Path]::GetFullPath($Exe).ToLowerInvariant()
$prefix = '"' + $exePath + '"'

function Get-BeeServices {
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -like 'Bee-*' -and $_.PathName -and $_.PathName.ToLowerInvariant().StartsWith($prefix)
    }
}

function Wait-Stopped([string]$Name) {
    $deadline = (Get-Date).AddSeconds(40)
    while ((Get-Service -Name $Name -ErrorAction Stop).Status -ne 'Stopped') {
        if ((Get-Date) -ge $deadline) {
            throw "service $Name did not stop within 40 seconds"
        }
        Start-Sleep -Milliseconds 200
    }
}

switch ($Action) {
    'stop' {
        $running = @()
        foreach ($service in Get-BeeServices) {
            $status = (Get-Service -Name $service.Name -ErrorAction Stop).Status
            if ($status -ne 'Stopped') {
                $running += $service.Name
                Stop-Service -Name $service.Name -ErrorAction Stop
                Wait-Stopped $service.Name
            }
        }
        if ($StateFile) {
            Set-Content -LiteralPath $StateFile -Value $running -Encoding ASCII
        }
    }
    'start' {
        if (-not $StateFile -or -not (Test-Path -LiteralPath $StateFile)) { exit 0 }
        $errors = @()
        foreach ($name in Get-Content -LiteralPath $StateFile) {
            if (-not $name) { continue }
            if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
                try {
                    Start-Service -Name $name -ErrorAction Stop
                } catch {
                    $errors += "$name`: $($_.Exception.Message)"
                }
            }
        }
        Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
        if ($errors.Count -gt 0) {
            throw ($errors -join '; ')
        }
    }
    'uninstall' {
        $errors = @()
        foreach ($service in Get-BeeServices) {
            try {
                if ((Get-Service -Name $service.Name -ErrorAction Stop).Status -ne 'Stopped') {
                    Stop-Service -Name $service.Name -ErrorAction Stop
                    Wait-Stopped $service.Name
                }
                & sc.exe delete $service.Name | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw "sc.exe delete returned $LASTEXITCODE"
                }
            } catch {
                $errors += "$($service.Name): $($_.Exception.Message)"
            }
        }
        if ($errors.Count -gt 0) {
            throw ($errors -join '; ')
        }
    }
}
