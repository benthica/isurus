#!/bin/sh
# Isurus installer (POSIX sh, curl | sh compatible)
# Repository: https://github.com/benthica/isurus
# Release assets & checksums convention from .github/workflows/release.yml:
#   isurus-linux-x86_64.tar.gz   (x86_64-unknown-linux-gnu)
#   isurus-linux-arm64.tar.gz    (aarch64-unknown-linux-gnu)
#   isurus-macos-arm64.tar.gz    (aarch64-apple-darwin)
#   isurus-macos-x86_64.tar.gz   (x86_64-apple-darwin)
#   isurus-windows-x86_64.zip    (x86_64-pc-windows-msvc)
#   SHA256SUMS                   (sha256sum output for all release archives)

set -eu

REPO="benthica/isurus"
DEFAULT_VERSION="latest"
DEFAULT_PREFIX="${HOME:-/usr/local}/.local"

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the Isurus compiler binary from official GitHub Releases.

Options:
  --version <ver>   Release version to install (e.g. 3.2.0, v3.2.0, or latest)
                    [default: latest; env: ISURUS_VERSION]
  --prefix <dir>    Installation prefix; binary goes to <dir>/bin/isurus
                    [default: $HOME/.local; env: ISURUS_PREFIX]
  --dry-run         Print the resolved target, URLs, and install plan without
                    downloading or modifying any files
  --insecure        Allow installation if SHA-256 verification cannot be
                    performed (NOT recommended)
  -h, --help        Show this help message and exit

Examples:
  curl -fsSL https://github.com/benthica/isurus/releases/latest/download/install.sh | sh
  sh install.sh --version v3.2.0 --prefix /usr/local
  sh install.sh --dry-run
EOF
}

log() {
    printf 'isurus-install: %s\n' "$*" >&2
}

die() {
    printf 'isurus-install: error: %s\n' "$*" >&2
    exit 1
}

detect_asset() {
    os="$(uname -s 2>/dev/null || printf 'unknown')"
    arch="$(uname -m 2>/dev/null || printf 'unknown')"

    case "$os" in
        Linux)
            os_name="linux"
            archive_ext="tar.gz"
            ;;
        Darwin)
            os_name="macos"
            archive_ext="tar.gz"
            ;;
        MINGW*|MSYS*|CYGWIN*)
            os_name="windows"
            archive_ext="zip"
            ;;
        *)
            die "unsupported operating system: $os"
            ;;
    esac

    case "$arch" in
        x86_64|amd64)
            arch_name="x86_64"
            ;;
        arm64|aarch64)
            arch_name="arm64"
            ;;
        *)
            die "unsupported CPU architecture: $arch (on $os)"
            ;;
    esac

    if [ "$os_name" = "windows" ]; then
        if [ "$arch_name" != "x86_64" ]; then
            die "unsupported Windows architecture: $arch (only isurus-windows-x86_64.zip is published)"
        fi
        printf 'isurus-windows-x86_64.zip'
    else
        printf 'isurus-%s-%s.%s' "$os_name" "$arch_name" "$archive_ext"
    fi
}

normalize_version() {
    raw="$1"
    if [ -z "$raw" ]; then
        die "--version requires a non-empty value"
    fi
    case "$raw" in
        latest)
            printf 'latest'
            ;;
        v*)
            printf '%s' "$raw"
            ;;
        *)
            printf 'v%s' "$raw"
            ;;
    esac
}

find_downloader() {
    if command -v curl >/dev/null 2>&1; then
        printf 'curl'
    elif command -v wget >/dev/null 2>&1; then
        printf 'wget'
    else
        die "neither curl nor wget is available"
    fi
}

download_file() {
    downloader="$1"
    url="$2"
    dest="$3"
    case "$downloader" in
        curl)
            curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "$url"
            ;;
        wget)
            wget -qO "$dest" "$url"
            ;;
        *)
            die "unknown downloader: $downloader"
            ;;
    esac
}

find_sha256_tool() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf 'sha256sum'
    elif command -v shasum >/dev/null 2>&1; then
        printf 'shasum'
    else
        printf 'none'
    fi
}

compute_sha256() {
    tool="$1"
    file="$2"
    case "$tool" in
        sha256sum)
            sha256sum "$file" | awk '{print $1}'
            ;;
        shasum)
            shasum -a 256 "$file" | awk '{print $1}'
            ;;
        *)
            die "no SHA-256 tool available"
            ;;
    esac
}

extract_expected_sha256() {
    sums_file="$1"
    asset_name="$2"
    awk -v target="$asset_name" '
        {
            name = $2
            sub(/^\*/, "", name)
            if (name == target) {
                print $1
                exit 0
            }
        }
    ' "$sums_file"
}

extract_archive() {
    archive_path="$1"
    dest_dir="$2"
    case "$archive_path" in
        *.tar.gz)
            tar -xzf "$archive_path" -C "$dest_dir"
            ;;
        *.zip)
            if command -v unzip >/dev/null 2>&1; then
                unzip -q "$archive_path" -d "$dest_dir"
            else
                if command -v pwsh >/dev/null 2>&1; then
                    ps_bin="pwsh"
                elif command -v powershell.exe >/dev/null 2>&1; then
                    ps_bin="powershell.exe"
                elif command -v powershell >/dev/null 2>&1; then
                    ps_bin="powershell"
                else
                    die "neither unzip nor PowerShell (pwsh/powershell.exe) is available to extract $archive_path"
                fi
                ps_src="$archive_path"
                ps_dst="$dest_dir"
                if command -v cygpath >/dev/null 2>&1; then
                    ps_src="$(cygpath -w "$archive_path")"
                    ps_dst="$(cygpath -w "$dest_dir")"
                fi
                ISURUS_ZIP_SRC="$ps_src" ISURUS_ZIP_DST="$ps_dst" "$ps_bin" \
                    -NoProfile -NonInteractive -Command \
                    'Expand-Archive -LiteralPath $env:ISURUS_ZIP_SRC -DestinationPath $env:ISURUS_ZIP_DST -Force'
            fi
            ;;
        *)
            die "unsupported archive format: $archive_path"
            ;;
    esac
}

main() {
    version="${ISURUS_VERSION:-$DEFAULT_VERSION}"
    prefix="${ISURUS_PREFIX:-$DEFAULT_PREFIX}"
    dry_run=0
    insecure=0

    while [ $# -gt 0 ]; do
        case "$1" in
            --version)
                [ $# -ge 2 ] || die "--version requires a value"
                version="$2"
                shift 2
                ;;
            --version=*)
                version="${1#--version=}"
                shift
                ;;
            --prefix)
                [ $# -ge 2 ] || die "--prefix requires a value"
                prefix="$2"
                shift 2
                ;;
            --prefix=*)
                prefix="${1#--prefix=}"
                shift
                ;;
            --dry-run)
                dry_run=1
                shift
                ;;
            --insecure)
                insecure=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown option: $1 (try --help)"
                ;;
        esac
    done

    [ -n "$prefix" ] || die "--prefix requires a non-empty directory"
    version="$(normalize_version "$version")"
    asset="$(detect_asset)"

    if [ "$version" = "latest" ]; then
        base_url="https://github.com/$REPO/releases/latest/download"
    else
        base_url="https://github.com/$REPO/releases/download/$version"
    fi

    archive_url="$base_url/$asset"
    checksums_url="$base_url/SHA256SUMS"
    bin_dir="$prefix/bin"
    case "$asset" in
        *.zip)
            bin_name="isurus.exe"
            ;;
        *)
            bin_name="isurus"
            ;;
    esac
    install_path="$bin_dir/$bin_name"
    sha_tool="$(find_sha256_tool)"

    if [ "$dry_run" -eq 1 ]; then
        printf 'Dry run: no files will be downloaded or modified.\n'
        printf '  repo:        %s\n' "$REPO"
        printf '  version:     %s\n' "$version"
        printf '  asset:       %s\n' "$asset"
        printf '  archive URL: %s\n' "$archive_url"
        printf '  checksums:   %s\n' "$checksums_url"
        printf '  sha256 tool: %s\n' "$sha_tool"
        printf '  insecure:    %s\n' "$insecure"
        printf '  destination: %s\n' "$install_path"
        exit 0
    fi

    downloader="$(find_downloader)"
    tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/isurus-install.XXXXXX")"
    cleanup() {
        rm -rf "$tmp_dir"
    }
    trap cleanup EXIT INT TERM

    archive_path="$tmp_dir/$asset"
    sums_path="$tmp_dir/SHA256SUMS"
    verified=0

    log "Downloading $archive_url"
    download_file "$downloader" "$archive_url" "$archive_path"

    if [ "$insecure" -eq 1 ]; then
        log "WARNING: --insecure specified; skipping SHA-256 verification"
    else
        if [ "$sha_tool" = "none" ]; then
            die "neither sha256sum nor shasum found; refusing unverified install (pass --insecure to override)"
        fi
        log "Downloading $checksums_url"
        if ! download_file "$downloader" "$checksums_url" "$sums_path"; then
            die "failed to download SHA256SUMS; refusing unverified install (pass --insecure to override)"
        fi
        expected_sha="$(extract_expected_sha256 "$sums_path" "$asset")"
        if [ -z "$expected_sha" ]; then
            die "checksum entry for $asset not found in SHA256SUMS; refusing unverified install (pass --insecure to override)"
        fi
        actual_sha="$(compute_sha256 "$sha_tool" "$archive_path")"
        case "$expected_sha" in
            *[!0-9a-fA-F]*)
                die "invalid checksum format in SHA256SUMS for $asset"
                ;;
        esac
        if [ "${#expected_sha}" -ne 64 ]; then
            die "unexpected checksum length in SHA256SUMS for $asset"
        fi
        expected_lower="$(printf '%s' "$expected_sha" | tr 'A-F' 'a-f')"
        actual_lower="$(printf '%s' "$actual_sha" | tr 'A-F' 'a-f')"
        if [ "$expected_lower" != "$actual_lower" ]; then
            die "SHA-256 mismatch for $asset (expected $expected_lower, got $actual_lower)"
        fi
        verified=1
        log "SHA-256 verified ($sha_tool): $actual_lower"
    fi

    extract_archive "$archive_path" "$tmp_dir"
    [ -f "$tmp_dir/$bin_name" ] || die "expected binary '$bin_name' not found inside $asset"

    mkdir -p "$bin_dir"
    if command -v install >/dev/null 2>&1; then
        install -m 0755 "$tmp_dir/$bin_name" "$install_path"
    else
        cp "$tmp_dir/$bin_name" "$install_path"
        chmod 0755 "$install_path"
    fi

    if [ "$verified" -eq 1 ]; then
        log "Installed verified binary to $install_path"
    else
        log "Installed UNVERIFIED binary to $install_path"
    fi

    case ":${PATH:-}:" in
        *":$bin_dir:"*)
            ;;
        *)
            log "Note: $bin_dir is not in your PATH. Add it with:"
            printf '  export PATH="%s:$PATH"\n' "$bin_dir" >&2
            ;;
    esac
}

main "$@"
