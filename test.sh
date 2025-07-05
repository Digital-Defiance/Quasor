#!/bin/bash

# Function to run repomix with appropriate ignores
function invoke_quasor_repomix() {
    npx repomix --ignore "**/target/" --ignore "**/coverage/" --ignore "repomix*.xml" --ignore "tmp.txt"
}

# Function to run tests with coverage for the 'quasor' crate
function invoke_quasor_test_with_coverage() {
    local proptest_cases=10000
    
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --proptest-cases)
                proptest_cases="$2"
                shift 2
                ;;
            -c|--cases)
                proptest_cases="$2"
                shift 2
                ;;
            -h|--help)
                echo "Usage: invoke_quasor_test_with_coverage [--proptest-cases N] [--cases N] [-c N]"
                echo "  --proptest-cases N, -c N: Number of proptest cases to run (default: 10000)"
                return 0
                ;;
            *)
                echo "Unknown option: $1"
                echo "Use --help for usage information"
                return 1
                ;;
        esac
    done

    echo "Setting environment variables for coverage..."
    
    # Store original environment variables
    local original_rustflags="$RUSTFLAGS"
    local original_llvm_profile_file="$LLVM_PROFILE_FILE"
    
    export PROPTEST_CASES="$proptest_cases"

    # Use an absolute path for the coverage data directory
    local coverage_data_dir="$(pwd)/coverage_data"
    
    if [[ ! -d "$coverage_data_dir" ]]; then
        mkdir -p "$coverage_data_dir"
    fi

    # Set up error handling
    set -e
    trap 'cleanup_coverage_env "$original_rustflags" "$original_llvm_profile_file" "$coverage_data_dir"' EXIT

    export RUSTFLAGS="-Cinstrument-coverage"
    export LLVM_PROFILE_FILE="$coverage_data_dir/mpp-%p-%m.profraw"
    
    echo "RUSTFLAGS set to: $RUSTFLAGS"
    echo "LLVM_PROFILE_FILE set to: $LLVM_PROFILE_FILE"
    echo "PROPTEST_CASES set to: $PROPTEST_CASES"

    echo "Running cargo test... (writes to tmp.txt)"
    cargo test -p quasor --no-fail-fast -- --nocapture 2>&1 | tee tmp.txt
    echo "Cargo test finished."

    echo "Checking for .profraw files in $coverage_data_dir..."
    ls -la "$coverage_data_dir" || echo "No files found in coverage data directory"

    echo "Running grcov to generate coverage report..."
    grcov "$coverage_data_dir" --binary-path ./target/debug/ -s . -t html --branch --ignore-not-existing -o ./coverage/ -p quasor
    echo "Coverage report generated in ./coverage/ folder."
}

# Cleanup function
function cleanup_coverage_env() {
    local original_rustflags="$1"
    local original_llvm_profile_file="$2"
    local coverage_data_dir="$3"
    
    echo "Restoring original environment variables..."
    
    if [[ -n "$original_rustflags" ]]; then
        export RUSTFLAGS="$original_rustflags"
    else
        unset RUSTFLAGS
    fi
    
    if [[ -n "$original_llvm_profile_file" ]]; then
        export LLVM_PROFILE_FILE="$original_llvm_profile_file"
    else
        unset LLVM_PROFILE_FILE
    fi
    
    echo "Environment variables restored."

    echo "Cleaning up raw coverage data..."
    if [[ -d "$coverage_data_dir" ]]; then
        rm -rf "$coverage_data_dir"
    fi
    echo "Cleanup complete."
}

# Main script logic - check if script is being sourced or executed
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    # Script is being executed directly
    case "${1:-}" in
        repomix)
            invoke_quasor_repomix
            ;;
        test|coverage)
            shift
            invoke_quasor_test_with_coverage "$@"
            ;;
        *)
            echo "Usage: $0 {repomix|test|coverage} [options]"
            echo ""
            echo "Commands:"
            echo "  repomix              Run repomix with appropriate ignores"
            echo "  test, coverage       Run tests with coverage generation"
            echo ""
            echo "For test/coverage options, use:"
            echo "  $0 test --help"
            exit 1
            ;;
    esac
else
    # Script is being sourced
    echo "Quasor test functions loaded. Available functions:"
    echo "  invoke_quasor_repomix"
    echo "  invoke_quasor_test_with_coverage [--proptest-cases N]"
fi
