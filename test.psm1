function Invoke-QuasorRepomix {
    npx repomix --ignore "**/target/" --ignore "**/coverage/" --ignore "repomix*.xml" --ignore "tmp.txt"
}

function Invoke-QuasorTestWithCoverage {
    param(
        [Int32]$ProptestCases = 10000
    )
    Write-Host "Setting environment variables for coverage..."
    $original_llvm_profile_file = $env:LLVM_PROFILE_FILE
    $env:PROPTEST_CASES = $ProptestCases

    # Use an absolute path for the coverage data directory
    $coverage_data_dir = Join-Path $PWD.Path "coverage_data"
    if (-not (Test-Path $coverage_data_dir)) {
        New-Item -ItemType Directory -Path $coverage_data_dir | Out-Null
    }

    try {
        # Restoring the Windows-specific stack size argument
        $env:RUSTFLAGS = "-Cinstrument-coverage -C link-args=/STACK:33554432"
        $env:LLVM_PROFILE_FILE = "$coverage_data_dir\mpp-%p-%m.profraw"
        
        Write-Host "RUSTFLAGS set to: $env:RUSTFLAGS"
        Write-Host "LLVM_PROFILE_FILE set to: $env:LLVM_PROFILE_FILE"
        Write-Host "PROPTEST_CASES set to: $env:PROPTEST_CASES"

        Write-Host "Running cargo test... (writes to tmp.txt)"
        cargo test -p quasor --no-fail-fast -- --nocapture 2>&1 | Tee-Object -FilePath tmp.txt
        Write-Host "Cargo test finished."

        Write-Host "Checking for .profraw files in $coverage_data_dir..."
        Get-ChildItem -Path $coverage_data_dir

        Write-Host "Running grcov to generate coverage report..."
        grcov $coverage_data_dir --binary-path ./target/debug/ -s . -t html --branch --ignore-not-existing -o ./coverage/ -p quasor
        Write-Host "Coverage report generated in ./coverage/ folder."
    }
    catch {
        Write-Host "An error occurred during the test or coverage generation process."
        Write-Error $_.Exception.Message
        return
    }
    finally {
        Write-Host "Restoring original environment variables..."
        $env:RUSTFLAGS = $original_rustflags
        $env:LLVM_PROFILE_FILE = $original_llvm_profile_file
        Write-Host "Environment variables restored."

        Write-Host "Cleaning up raw coverage data..."
        if (Test-Path $coverage_data_dir) {
            Remove-Item -Recurse -Force $coverage_data_dir
        }
        Write-Host "Cleanup complete."
    }
}