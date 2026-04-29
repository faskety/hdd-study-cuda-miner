param(
    [string]$Configuration = "Release",
    [string]$BuildDir = "build",
    [string]$CudaArchitectures = "native"
)

$ErrorActionPreference = "Stop"

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found."
}

$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) {
    throw "Visual Studio Build Tools with C++ workload not found."
}

$devCmd = Join-Path $vsPath "Common7\Tools\VsDevCmd.bat"
if (-not (Test-Path $devCmd)) {
    $devCmd = Join-Path $vsPath "Common7\Tools\LaunchDevCmd.bat"
}
if (-not (Test-Path $devCmd)) {
    throw "No Visual Studio developer command script found."
}

$sourceDir = (Resolve-Path $PSScriptRoot).Path
$buildDirPath = Join-Path $sourceDir $BuildDir
$buildDirFullPath = [System.IO.Path]::GetFullPath($buildDirPath)

$cachePath = Join-Path $buildDirFullPath "CMakeCache.txt"
if (Test-Path -LiteralPath $cachePath) {
    $cachedHome = Select-String -LiteralPath $cachePath -Pattern '^CMAKE_HOME_DIRECTORY:INTERNAL=(.*)$' |
        Select-Object -First 1
    $cachedSourceDir = if ($cachedHome) { $cachedHome.Matches[0].Groups[1].Value } else { "" }
    if ($cachedSourceDir -and -not ([System.IO.Path]::GetFullPath($cachedSourceDir).Equals($sourceDir, [System.StringComparison]::OrdinalIgnoreCase))) {
        Write-Host "Removing stale CMake metadata from previous source path: $cachedSourceDir"
        foreach ($item in @("CMakeCache.txt", "CMakeFiles", "build.ninja", "cmake_install.cmake", ".ninja_deps", ".ninja_log")) {
            $target = [System.IO.Path]::GetFullPath((Join-Path $buildDirFullPath $item))
            if (-not $target.StartsWith($buildDirFullPath, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing to remove path outside build dir: $target"
            }
            if (Test-Path -LiteralPath $target) {
                Remove-Item -LiteralPath $target -Recurse -Force
            }
        }
    }
}

$configure = @(
    "cmake",
    "-S", "`"$sourceDir`"",
    "-B", "`"$buildDirPath`"",
    "-G", "Ninja",
    "-DCMAKE_BUILD_TYPE=$Configuration",
    "-DCMAKE_C_COMPILER=cl.exe",
    "-DCMAKE_CXX_COMPILER=cl.exe",
    "-DCMAKE_CUDA_ARCHITECTURES=$CudaArchitectures"
) -join " "

$build = @(
    "cmake",
    "--build", "`"$buildDirPath`"",
    "--config", $Configuration
) -join " "

$command = "`"$devCmd`" -arch=amd64 -host_arch=amd64 && $configure && $build"
cmd /c $command
