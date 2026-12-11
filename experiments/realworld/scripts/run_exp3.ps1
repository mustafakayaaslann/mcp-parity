$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$RwRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvPy = Join-Path $RwRoot ".venv\Scripts\python.exe"
$VmDir = Join-Path $RwRoot ".vm"
$MachinesDir = Join-Path $VmDir "machines"
$IsoPath = Join-Path $VmDir "ubuntu-24.04.5-live-server-amd64.iso"
$TemplatePath = Join-Path $PSScriptRoot "ubuntu24_autoinstall_template.yaml"
$ScanScript = Join-Path $PSScriptRoot "vm_guest_scan.py"

$VBoxDir = if ($env:VBOX_MSI_INSTALL_PATH) {
    $env:VBOX_MSI_INSTALL_PATH.TrimEnd('\', '/')
} else {
    Join-Path $env:ProgramFiles "Oracle\VirtualBox"
}
$VBox = Join-Path $VBoxDir "VBoxManage.exe"
$GaIso = Join-Path $VBoxDir "VBoxGuestAdditions.iso"
$VmName = "mcp-parity-scan-ubuntu24"
$VmUser = "parityscan"
$VmPass = "ParityVmLocal2026!"

if (-not (Test-Path $VBox)) { throw "VBoxManage.exe not found at $VBox (install VirtualBox or set VBOX_MSI_INSTALL_PATH)" }
if (-not (Test-Path $GaIso)) { throw "VBoxGuestAdditions.iso not found at $GaIso" }
if (-not (Test-Path $VenvPy)) { throw "Missing host venv at $VenvPy. Run scripts\setup_env.ps1 first." }
if (-not (Test-Path $TemplatePath)) { throw "Missing autoinstall template at $TemplatePath" }

New-Item -ItemType Directory -Force -Path $MachinesDir | Out-Null

# 1. Ensure official Ubuntu 24.04.5 ISO is downloaded and SHA256-verified
& $VenvPy (Join-Path $PSScriptRoot "download_ubuntu_iso.py")
if ($LASTEXITCODE -ne 0) { throw "Ubuntu ISO download/verification failed." }

$targetDrive = (Get-Item $RwRoot).PSDrive
$freeGb = $targetDrive.Free / 1GB
Write-Host ("Free space on $($targetDrive.Name):: {0:N2} GB" -f $freeGb)
if ($freeGb -lt 8.0) { throw "Insufficient free disk space on $($targetDrive.Name): (< 8 GB)." }

function Invoke-VBoxQuiet([string[]]$VBoxArgs) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $VBox @VBoxArgs 2>$null
        return @{ ExitCode = $LASTEXITCODE; Output = ($out -join "`n") }
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Test-GuestReady {
    $res = Invoke-VBoxQuiet @("guestcontrol", $VmName, "run", "--exe", "/usr/bin/id", "--username", $VmUser, "--password", $VmPass)
    return ($res.ExitCode -eq 0)
}

function Invoke-GuestBash([string]$ScriptText) {
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ScriptText))
    & $VBox guestcontrol $VmName run --exe /bin/bash --username $VmUser --password $VmPass -- -c "echo $b64 | base64 -d | bash -e"
    if ($LASTEXITCODE -ne 0) { throw "Guest command failed (exit $LASTEXITCODE)" }
}

$hasCleanSnap = $false
$vmAlreadyRunningReady = $false
$vmList = (Invoke-VBoxQuiet @("list", "vms")).Output
if ($vmList -match [regex]::Escape("`"$VmName`"")) {
    $snapList = (Invoke-VBoxQuiet @("snapshot", $VmName, "list")).Output
    if ($snapList -match "clean-base") {
        $hasCleanSnap = $true
    } elseif (Test-GuestReady) {
        $vmAlreadyRunningReady = $true
    }
}

if ($hasCleanSnap) {
    Write-Host "Found existing VM '$VmName' with snapshot 'clean-base'. Restoring clean-base..."
    Invoke-VBoxQuiet @("controlvm", $VmName, "poweroff") | Out-Null
    Start-Sleep -Seconds 2
    & $VBox snapshot $VmName restore "clean-base"
    if ($LASTEXITCODE -ne 0) { throw "Failed to restore clean-base snapshot" }
    & $VBox startvm $VmName --type headless
    if ($LASTEXITCODE -ne 0) { throw "Failed to start VM from clean-base" }
    $ready = $false
    for ($i = 0; $i -lt 3; $i++) {
        if (Test-GuestReady) { $ready = $true; break }
        Start-Sleep -Seconds 10
    }
    if (-not $ready) {
        Write-Host "GuestControl session stale after online-snapshot restore; performing clean ACPI reboot..."
        Invoke-VBoxQuiet @("controlvm", $VmName, "acpipowerbutton") | Out-Null
        for ($w = 0; $w -lt 15; $w++) {
            Start-Sleep -Seconds 2
            $st = (Invoke-VBoxQuiet @("showvminfo", $VmName, "--machinereadable")).Output
            if ($st -match 'VMState="poweroff"') { break }
        }
        $st = (Invoke-VBoxQuiet @("showvminfo", $VmName, "--machinereadable")).Output
        if ($st -notmatch 'VMState="poweroff"') {
            Invoke-VBoxQuiet @("controlvm", $VmName, "poweroff") | Out-Null
            Start-Sleep -Seconds 2
        }
        & $VBox startvm $VmName --type headless
        if ($LASTEXITCODE -ne 0) { throw "Failed to start VM after ACPI reboot" }
        for ($i = 0; $i -lt 30; $i++) {
            if (Test-GuestReady) { $ready = $true; break }
            Start-Sleep -Seconds 10
        }
    }
    if (-not $ready) { throw "VM restored from clean-base did not respond to guestcontrol" }
}
elseif ($vmAlreadyRunningReady) {
    Write-Host "Found already-booted VM '$VmName' with working guestcontrol; proceeding to provisioning and clean-base snapshot..."
}
else {
    $installed = $false
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        Write-Host "=== Unattended Ubuntu 24.04.5 install attempt $attempt/2 ==="
        $vmExists = ((Invoke-VBoxQuiet @("list", "vms")).Output) -match [regex]::Escape("`"$VmName`"")
        if ($vmExists) {
            Invoke-VBoxQuiet @("controlvm", $VmName, "poweroff") | Out-Null
            Start-Sleep -Seconds 2
            Invoke-VBoxQuiet @("unregistervm", $VmName, "--delete") | Out-Null
            Start-Sleep -Seconds 2
        }
        $vmFolder = Join-Path $MachinesDir $VmName
        if (Test-Path $vmFolder) { Remove-Item -Recurse -Force $vmFolder }

        $vdiPath = Join-Path $vmFolder "disk.vdi"
        & $VBox createvm --name $VmName --ostype "Ubuntu24_LTS_64" --basefolder $MachinesDir --register
        if ($LASTEXITCODE -ne 0) { throw "createvm failed" }

        & $VBox modifyvm $VmName `
            --memory 4096 --cpus 2 --vram 16 --graphicscontroller vmsvga `
            --boot1 dvd --boot2 disk --boot3 none --boot4 none --rtcuseutc on `
            --nic1 nat --nic2 none --nic3 none --nic4 none `
            --clipboard-mode disabled --draganddrop disabled `
            --audio-enabled off --usb off
        if ($LASTEXITCODE -ne 0) { throw "modifyvm failed" }

        & $VBox createmedium disk --filename $vdiPath --size 25600 --format VDI --variant Standard
        if ($LASTEXITCODE -ne 0) { throw "createmedium failed" }

        & $VBox storagectl $VmName --name "SATA" --add sata --controller IntelAHCI --portcount 4 --bootable on
        if ($LASTEXITCODE -ne 0) { throw "storagectl failed" }

        & $VBox storageattach $VmName --storagectl "SATA" --port 0 --device 0 --type hdd --medium $vdiPath
        if ($LASTEXITCODE -ne 0) { throw "storageattach hdd failed" }

        & $VBox storageattach $VmName --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium emptydrive
        if ($LASTEXITCODE -ne 0) { throw "storageattach emptydrive failed" }

        & $VBox unattended install $VmName `
            --iso=$IsoPath `
            --user=$VmUser `
            --user-password=$VmPass `
            --admin-password=$VmPass `
            --full-user-name="Parity Scanner" `
            --install-additions `
            --additions-iso=$GaIso `
            --locale=en_US `
            --country=US `
            --time-zone=UTC `
            --hostname=parityscan.local `
            --script-template=$TemplatePath
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "VBoxManage unattended install failed on attempt $attempt."
            continue
        }

        $vmInfo = & $VBox showvminfo $VmName --machinereadable
        if ($vmInfo -match "SharedFolderNameMachineMapping") {
            throw "Isolation check failed: shared folders must not be configured."
        }
        if (-not ($vmInfo -match 'clipboard="disabled"') -or -not ($vmInfo -match 'draganddrop="disabled"')) {
            throw "Isolation check failed: clipboard/draganddrop must be disabled."
        }
        if (-not ($vmInfo -match "VBoxGuestAdditions\.iso")) {
            Write-Host "Attaching VBoxGuestAdditions.iso to SATA port 3..."
            & $VBox storageattach $VmName --storagectl "SATA" --port 3 --device 0 --type dvddrive --medium $GaIso
        }

        Write-Host "Starting VM headless..."
        & $VBox startvm $VmName --type headless
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "startvm failed on attempt $attempt."
            continue
        }

        Write-Host "Waiting for Ubuntu autoinstall + reboot + Guest Additions (up to 22 min)..."
        $startAt = Get-Date
        $deadline = $startAt.AddMinutes(22)
        $pollIdx = 0
        $sentEnter = $false
        while ((Get-Date) -lt $deadline) {
            if (Test-GuestReady) {
                $installed = $true
                break
            }
            $pollIdx++
            if (($pollIdx % 6) -eq 0) {
                $elapsedMin = [math]::Round(((Get-Date) - $startAt).TotalMinutes, 1)
                $infoNow = (Invoke-VBoxQuiet @("showvminfo", $VmName, "--machinereadable")).Output
                $vmSt = ($infoNow -split "`n" | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
                Write-Host "  [${elapsedMin}m] waiting for guestcontrol ($vmSt)..."
                if ((-not $sentEnter) -and ($elapsedMin -ge 4.0) -and ($infoNow -match '"SATA-1-0"="none"')) {
                    Write-Host "  Installer DVD ejected; sending Enter scancode in case reboot prompt is waiting..."
                    Invoke-VBoxQuiet @("controlvm", $VmName, "keyboardputscancode", "1c", "9c") | Out-Null
                    $sentEnter = $true
                }
            }
            Start-Sleep -Seconds 20
        }
        if ($installed) { break }
        Write-Warning "Attempt $attempt timed out waiting for guestcontrol readiness."
        $diagShot = Join-Path $VmDir "attempt${attempt}_timeout.png"
        Invoke-VBoxQuiet @("controlvm", $VmName, "screenshotpng", $diagShot) | Out-Null
    }

    if (-not $installed) {
        throw "STOP: VBoxManage unattended install failed after 2 attempts. Do NOT fall back to host."
    }
}

if (-not $hasCleanSnap) {
    $vmInfoFinal = (Invoke-VBoxQuiet @("showvminfo", $VmName, "--machinereadable")).Output
    if ($vmInfoFinal -match "SharedFolderNameMachineMapping") {
        throw "Isolation check failed: shared folders must not be configured."
    }
    if (-not ($vmInfoFinal -match 'clipboard="disabled"') -or -not ($vmInfoFinal -match 'draganddrop="disabled"')) {
        throw "Isolation check failed: clipboard/draganddrop must be disabled."
    }

    Write-Host "Guest Additions online! Copying local repo snapshot and provisioning Python 3.12 + Node 22 LTS + mcp-parity inside VM..."
    $RepoTar = Join-Path $VmDir "mcp-parity-src.tar"
    & git -C $RepoRoot archive --format=tar -o $RepoTar HEAD
    if ($LASTEXITCODE -ne 0) { throw "git archive failed" }
    & $VBox guestcontrol $VmName copyto --username $VmUser --password $VmPass --target-directory "/home/parityscan/" $RepoTar
    if ($LASTEXITCODE -ne 0) { throw "copyto mcp-parity-src.tar failed" }

    $provScript = @'
set -euo pipefail
export PYTHONUTF8=1
export PATH="/usr/local/bin:$PATH"
python3 --version
if ! command -v node >/dev/null 2>&1; then
  cd /tmp
  curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt -o NODE_SHA256
  TARBALL=$(grep 'linux-x64\.tar\.xz$' NODE_SHA256 | awk '{print $2}' | head -n1)
  curl -fsSL "https://nodejs.org/dist/latest-v22.x/${TARBALL}" -o "${TARBALL}"
  grep " ${TARBALL}$" NODE_SHA256 | sha256sum -c -
  sudo tar -xJf "${TARBALL}" -C /usr/local --strip-components=1
  rm -f NODE_SHA256 "${TARBALL}"
fi
node --version
npm --version
rm -rf /home/parityscan/mcp-parity
mkdir -p /home/parityscan/mcp-parity
tar -xf /home/parityscan/mcp-parity-src.tar -C /home/parityscan/mcp-parity
rm -f /home/parityscan/mcp-parity-src.tar
if [ ! -d /home/parityscan/parity-venv ]; then
  python3 -m venv /home/parityscan/parity-venv
fi
/home/parityscan/parity-venv/bin/pip install --upgrade pip
/home/parityscan/parity-venv/bin/pip install /home/parityscan/mcp-parity mcp
'@
    Invoke-GuestBash $provScript

    & $VBox guestcontrol $VmName copyto --username $VmUser --password $VmPass --target-directory "/home/parityscan/" $ScanScript
    if ($LASTEXITCODE -ne 0) { throw "copyto vm_guest_scan.py failed" }

    Write-Host "Powering off VM cleanly before taking cold clean-base snapshot (BEFORE any third-party MCP package)..."
    Invoke-VBoxQuiet @("controlvm", $VmName, "acpipowerbutton") | Out-Null
    for ($w = 0; $w -lt 20; $w++) {
        Start-Sleep -Seconds 2
        $stSnap = (Invoke-VBoxQuiet @("showvminfo", $VmName, "--machinereadable")).Output
        if ($stSnap -match 'VMState="poweroff"') { break }
    }
    & $VBox snapshot $VmName take "clean-base" --description "Ubuntu 24.04 + Python 3.12 + Node 22 LTS + mcp-parity before third-party MCP packages"
    if ($LASTEXITCODE -ne 0) { throw "Failed to take clean-base snapshot" }
    $stPost = (Invoke-VBoxQuiet @("showvminfo", $VmName, "--machinereadable")).Output
    if ($stPost -match 'VMState="poweroff"') {
        & $VBox startvm $VmName --type headless
        if ($LASTEXITCODE -ne 0) { throw "Failed to boot VM after clean-base snapshot" }
        $postReady = $false
        for ($i = 0; $i -lt 24; $i++) {
            if (Test-GuestReady) { $postReady = $true; break }
            Start-Sleep -Seconds 5
        }
        if (-not $postReady) { throw "VM did not respond to guestcontrol after clean-base boot" }
    }
}
else {
    & $VBox guestcontrol $VmName copyto --username $VmUser --password $VmPass --target-directory "/home/parityscan/" $ScanScript
    if ($LASTEXITCODE -ne 0) { throw "copyto vm_guest_scan.py failed after clean-base restore" }
}

Write-Host "Running passive tools/list ecosystem scan inside VM..."
& $VBox guestcontrol $VmName run `
    --exe /home/parityscan/parity-venv/bin/python `
    --username $VmUser --password $VmPass `
    -- /home/parityscan/vm_guest_scan.py
if ($LASTEXITCODE -ne 0) { throw "vm_guest_scan.py failed inside VM" }

Write-Host "Copying scan.md, scan_raw.csv, PRIVATE_disclosure_candidates.md out of VM via guestcontrol copyfrom..."
$CopyDstDir = "$($RwRoot.TrimEnd('\'))\"
foreach ($f in @("scan.md", "scan_raw.csv", "PRIVATE_disclosure_candidates.md")) {
    & $VBox guestcontrol $VmName copyfrom --username $VmUser --password $VmPass --target-directory $CopyDstDir "/home/parityscan/out/$f"
    if ($LASTEXITCODE -ne 0) { throw "copyfrom $f failed" }
}

Write-Host "Shutting down VM cleanly..."
Invoke-VBoxQuiet @("controlvm", $VmName, "acpipowerbutton") | Out-Null
Start-Sleep -Seconds 5
$vmState = (Invoke-VBoxQuiet @("showvminfo", $VmName, "--machinereadable")).Output
if ($vmState -notmatch 'VMState="poweroff"') {
    Invoke-VBoxQuiet @("controlvm", $VmName, "poweroff") | Out-Null
}
Write-Host "Experiment 3 VM scan complete!"
