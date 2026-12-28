param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('check', 'uninstall')]
    [string]$Action,
    [Parameter(Mandatory = $true)]
    [string]$Exe
)

$ErrorActionPreference = 'Stop'
$exePath = [IO.Path]::GetFullPath($Exe).ToLowerInvariant()
$prefix = '"' + $exePath + '"'

function Get-BeeServices {
    Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object {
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
    'check' {
        foreach ($service in Get-BeeServices) {
            if ($service.State -ne 'Stopped') {
                throw "Stop $($service.Name) and check peering-control before upgrading."
            }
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
