#!/bin/sh
set -eu

REPO="${VYCHECK_REPO:-vyto4ka/vycheck}"
BASE_URL="${VYCHECK_BASE_URL:-https://github.com/${REPO}/releases/latest/download}"

die() { printf 'vycheck: ошибка: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

STAGE=""
cleanup() {
    if [ -n "${STAGE}" ] && [ -d "${STAGE}" ]; then
        rm -rf "${STAGE}" 2>/dev/null || true
    fi
}
trap 'cleanup' EXIT INT TERM HUP

fetch() {
    url=$1
    out=$2
    if have curl; then
        curl -fsSL --connect-timeout 8 --max-time 60 "$url" -o "$out"
    elif have wget; then
        wget -q -T 15 "$url" -O "$out"
    else
        die "требуется curl или wget"
    fi
}

detect_asset() {
    os_name=$(uname -s)
    case "$os_name" in
        Linux) asset_os="linux" ;;
        *) die "поддерживается только Linux (обнаружено: $os_name)" ;;
    esac

    arch_name=$(uname -m)
    case "$arch_name" in
        x86_64 | amd64) asset_arch="amd64" ;;
        aarch64 | arm64) asset_arch="arm64" ;;
        *) die "неподдерживаемая архитектура: $arch_name (доступны amd64, arm64)" ;;
    esac

    printf 'vycheck_%s_%s.tar.gz' "$asset_os" "$asset_arch"
}

pick_exec_stage() {
    uid_val=$(id -u 2>/dev/null || printf '0')
    for base in "/dev/shm" "/run/user/${uid_val}" "${TMPDIR:-/tmp}" "/tmp" "/var/tmp"; do
        if [ ! -d "$base" ] || [ ! -w "$base" ]; then
            continue
        fi
        cand=$(mktemp -d "${base}/.vycheck.XXXXXXXX" 2>/dev/null || true)
        if [ -z "$cand" ] || [ ! -d "$cand" ]; then
            continue
        fi

        probe="${cand}/.probe"
        printf '#!/bin/sh\nexit 0\n' > "$probe" 2>/dev/null || { rm -rf "$cand"; continue; }
        chmod 700 "$probe" 2>/dev/null || { rm -rf "$cand"; continue; }
        if "$probe" >/dev/null 2>&1; then
            rm -f "$probe"
            printf '%s' "$cand"
            return 0
        fi
        rm -rf "$cand"
    done
    die "не удалось найти каталог с правом запуска (проверьте флаг noexec на /dev/shm и /tmp)"
}

verify_sha256() {
    archive_path=$1
    sums_path=$2
    asset_name=$3

    expected=$(awk -v target="$asset_name" '$2 == target || $2 == ("*" target) { print $1; exit }' "$sums_path")
    [ -n "$expected" ] || die "не найдена контрольная сумма для $asset_name в checksums.txt"

    if have sha256sum; then
        actual=$(sha256sum "$archive_path" | awk '{print $1}')
    elif have shasum; then
        actual=$(shasum -a 256 "$archive_path" | awk '{print $1}')
    else
        die "требуется sha256sum или shasum для проверки целостности бинарника"
    fi

    [ "$actual" = "$expected" ] || die "несовпадение SHA-256 для $asset_name (ожидалось $expected, получено $actual)"
}

main() {
    have tar || die "требуется утилита tar"
    asset=$(detect_asset)
    STAGE=$(pick_exec_stage)

    archive="${STAGE}/${asset}"
    sums="${STAGE}/checksums.txt"

    fetch "${BASE_URL}/${asset}" "$archive" || die "не удалось скачать ${BASE_URL}/${asset}"
    fetch "${BASE_URL}/checksums.txt" "$sums" || die "не удалось скачать ${BASE_URL}/checksums.txt"
    verify_sha256 "$archive" "$sums" "$asset"

    tar -xzf "$archive" -C "$STAGE" || die "не удалось распаковать $asset"
    rm -f "$archive" "$sums"

    bin_path="${STAGE}/vycheck"
    [ -f "$bin_path" ] || die "в архиве отсутствует исполняемый файл vycheck"
    chmod 700 "$bin_path"

    set +e
    if [ -t 1 ] && [ ! -t 0 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
        "$bin_path" --self-unlink --stage-dir "$STAGE" "$@" < /dev/tty
    else
        "$bin_path" --self-unlink --stage-dir "$STAGE" "$@"
    fi
    rc=$?
    set -e

    cleanup
    exit "$rc"
}

main "$@"
