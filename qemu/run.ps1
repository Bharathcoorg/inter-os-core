# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

param(
    [switch]$NoDisplay = $false,
    [int]$TimeoutSeconds = 0
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $scriptDir
$imagePath = "$rootDir\target\inter-os-bios.img"
$dataPath = if ($env:DATA_DISK_PATH) { $env:DATA_DISK_PATH } else { "$rootDir\target\inter-os-data-master.img" }
. (Join-Path $rootDir "tools\qemu_env.ps1")
$qemuBin = Resolve-QemuPath "qemu-system-x86_64.exe"

if (-not (Test-Path $imagePath)) {
    Write-Host "Disk image not found. Running build.ps1 first..." -ForegroundColor Yellow
    & "$scriptDir\build.ps1"
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Booting InterOS Core in QEMU" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Image: $imagePath"
Write-Host "QEMU:  $qemuBin"

$qemuArgs = @(
    "-machine", "q35",
    "-accel", "whpx,kernel-irqchip=off",
    "-accel", "tcg",
    "-cpu", "qemu64,-svm",
    "-smp", "4",
    # q35's default controller is AHCI, and the guest's legacy PIO ATA driver
    # only probes 0x1F0/0x3F6. A bare `index=0/1` lands on an AHCI port, so the
    # guest finds no disk and every persistent write is refused. Attaching a
    # PIIX IDE controller and naming the bus units is what the boot verifiers
    # and the Studio launcher use.
    "-device", "piix3-ide,id=ide",
    "-drive", "format=raw,file=$imagePath,if=none,id=bootd",
    "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
    "-drive", "format=raw,file=$dataPath,if=none,id=datad",
    "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
    # WHY 8 GiB: the memory class of the phones this platform is going to carry.
    # The generative model's weights are 2.08 GB and the run is priced against
    # the device's own free RAM, so a device sized below the model class refuses
    # the model for want of memory the phone it is modelled on has.
    "-m", "8192M",
    "-serial", "stdio",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"
)

# The guest formats the Primary Slave as its filesystem and treats the Primary
# Master as the boot image. Handing it a single disk makes it fall back to
# formatting the boot image, which destroys the bootloader stages the kernel is
# embedded in, so every boot after the first runs a corrupted kernel.
if (-not (Test-Path $dataPath)) {
    $qemuImg = Resolve-QemuPath "qemu-img.exe"
    & $qemuImg create -f raw $dataPath 6G | Out-Null
    Write-Host "Created data disk: $dataPath (6GB)" -ForegroundColor DarkGray
}

if ($NoDisplay) {
    $qemuArgs += @("-display", "none")
} else {
    $qemuArgs += @(
        "-vga", "none",
    "-device", "virtio-vga,edid=on,xres=720,yres=1440",
        "-device", "qemu-xhci,id=xhci0",
        "-device", "usb-tablet,bus=xhci0.0"
    )
}

& $qemuBin @qemuArgs
