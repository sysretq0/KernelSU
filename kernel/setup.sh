#!/bin/sh
set -eu

GKI_ROOT=$(pwd)
COPY_MODE=0
NO_UPDATE=0

display_usage() {
    echo "Usage: $0 [--cleanup | [--copy] [--no-update] [<commit-or-tag>]]"
    echo "  --cleanup:              Cleans up previous modifications made by the script."
    echo "  --copy:                 Copies kernel/ and uapi/ into drivers/kernelsu"
    echo "                          instead of symlinking it, and pins KSU_VERSION."
    echo "  --no-update:            Skips git stash/pull (use with a prepared checkout)."
    echo "  <commit-or-tag>:        Sets up or updates the KernelSU to specified tag or commit."
    echo "  -h, --help:             Displays this usage information."
    echo "  (no args):              Sets up or updates the KernelSU environment to the latest tagged version."
}

initialize_variables() {
    if test -d "$GKI_ROOT/common/drivers"; then
         DRIVER_DIR="$GKI_ROOT/common/drivers"
    elif test -d "$GKI_ROOT/drivers"; then
         DRIVER_DIR="$GKI_ROOT/drivers"
    else
         echo '[ERROR] "drivers/" directory not found.'
         exit 127
    fi

    DRIVER_MAKEFILE=$DRIVER_DIR/Makefile
    DRIVER_KCONFIG=$DRIVER_DIR/Kconfig
}

# Reverts modifications made by this script
perform_cleanup() {
    echo "[+] Cleaning up..."
    if [ -L "$DRIVER_DIR/kernelsu" ] || [ -d "$DRIVER_DIR/kernelsu" ]; then
        rm -rf "$DRIVER_DIR/kernelsu" && echo "[-] KernelSU removed."
    fi
    grep -q "kernelsu" "$DRIVER_MAKEFILE" && sed -i '/kernelsu/d' "$DRIVER_MAKEFILE" && echo "[-] Makefile reverted."
    grep -q "drivers/kernelsu/Kconfig" "$DRIVER_KCONFIG" && sed -i '/drivers\/kernelsu\/Kconfig/d' "$DRIVER_KCONFIG" && echo "[-] Kconfig reverted."
    if [ -d "$GKI_ROOT/KernelSU" ]; then
        rm -rf "$GKI_ROOT/KernelSU" && echo "[-] KernelSU directory deleted."
    fi
}

# Sets up or update KernelSU environment
setup_kernelsu() {
    echo "[+] Setting up KernelSU..."
    if [ ! -d "$GKI_ROOT/KernelSU" ]; then
        git clone https://github.com/tiann/KernelSU "$GKI_ROOT/KernelSU" && echo "[+] Repository cloned."
    fi
    cd "$GKI_ROOT/KernelSU"
    if [ "$NO_UPDATE" = "0" ]; then
        git stash && echo "[-] Stashed current changes."
        if [ "$(git status | grep -Po 'v\d+(\.\d+)*' | head -n1)" ]; then
            git checkout main && echo "[-] Switched to main branch."
        fi
        git pull && echo "[+] Repository updated."
        if [ -z "${1-}" ]; then
            git checkout "$(git describe --abbrev=0 --tags)" && echo "[-] Checked out latest tag."
        else
            git checkout "$1" && echo "[-] Checked out $1." || echo "[-] Checkout default branch"
        fi
    elif [ -n "${1-}" ]; then
        git checkout "$1" && echo "[-] Checked out $1."
    fi
    cd "$DRIVER_DIR"
    if [ "$COPY_MODE" = "1" ]; then
        rm -rf kernelsu
        mkdir -p kernelsu
        cp -a "$GKI_ROOT/KernelSU/kernel/." kernelsu/
        rm -rf kernelsu/.clang-format kernelsu/.clangd.example kernelsu/.gitignore \
               kernelsu/.vscode kernelsu/build-all.sh kernelsu/build-all-x64.sh \
               kernelsu/setup.sh
        rm -f kernelsu/include/uapi
        mkdir -p kernelsu/include/uapi
        cp -a "$GKI_ROOT/KernelSU/uapi/." kernelsu/include/uapi/
        KSU_VERSION=$(expr 30000 + "$(git -C "$GKI_ROOT/KernelSU" rev-list --count HEAD)")
        printf '%s\n' "$KSU_VERSION" > kernelsu/ksu_version
        echo "[+] Copied kernel tree (KSU_VERSION=$KSU_VERSION)."
    else
        ln -sf "$(realpath --relative-to="$DRIVER_DIR" "$GKI_ROOT/KernelSU/kernel")" "kernelsu" && echo "[+] Symlink created."
    fi

    # Add entries in Makefile and Kconfig if not already existing
    grep -q "kernelsu" "$DRIVER_MAKEFILE" || printf "\nobj-\$(CONFIG_KSU) += kernelsu/\n" >> "$DRIVER_MAKEFILE" && echo "[+] Modified Makefile."
    grep -q "source \"drivers/kernelsu/Kconfig\"" "$DRIVER_KCONFIG" || sed -i "/endmenu/i\source \"drivers/kernelsu/Kconfig\"" "$DRIVER_KCONFIG" && echo "[+] Modified Kconfig."
    echo '[+] Done.'
}

# Process command-line arguments
MODE="setup"
TARGET=""
for arg in "$@"; do
    case "$arg" in
        -h|--help)
            display_usage
            exit 0
            ;;
        --cleanup)
            MODE="cleanup"
            ;;
        --copy)
            COPY_MODE=1
            ;;
        --no-update)
            NO_UPDATE=1
            ;;
        -*)
            echo "Unknown option: $arg" >&2
            display_usage >&2
            exit 2
            ;;
        *)
            TARGET="$arg"
            ;;
    esac
done

initialize_variables
if [ "$MODE" = "cleanup" ]; then
    perform_cleanup
else
    setup_kernelsu "$TARGET"
fi
