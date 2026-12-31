#!/usr/bin/env sh
# SmartMCP Bridge 1-command installer for macOS and Linux.
# Usage:
#   curl -fsSL https://smartmcp.app/install.sh | sh
#   curl -fsSL https://smartmcp.app/install.sh | sh -s -- --modify-path
# Options:
#   --dry-run                Print resolved platform archive, release URL, target path,
#                            and PATH/shell plan without downloading or writing files
#   --modify-path            Opt-in idempotent PATH update in ~/.zshrc (respecting ZDOTDIR),
#                            ~/.bash_profile (macOS bash), or ~/.bashrc; never modifies shell
#                            profiles by default
#   -h, --help               Print concise usage and exit 0
# Optional environment variables:
#   SMARTMCP_BRIDGE_VERSION  Pin a release tag (e.g. v1.0.0); default: latest
#   SMARTMCP_INSTALL_DIR     Target install directory; default: ~/.local/bin
#   SMARTMCP_MODIFY_PATH=1   Opt into idempotent PATH update (same as --modify-path)
#   SMARTMCP_VERIFY_COSIGN=1 Require Sigstore Cosign OIDC verification of SHA256SUMS.txt
#                            against SHA256SUMS.txt.sigstore.json before extracting
set -eu

REPO="TateStudio/smartmcp.app"
BINARY_NAME="smartmcp-bridge"
COSIGN_OIDC_ISSUER="https://token.actions.githubusercontent.com"
COSIGN_IDENTITY_REGEXP="^https://github\.com/TateStudio/(SmartMCP|smartmcp\.app)/\.github/workflows/release-cosign\.yml@refs/tags/v"
VERSION="${SMARTMCP_BRIDGE_VERSION:-latest}"
DRY_RUN=0
MODIFY_PATH=0
VERIFY_COSIGN=0
PATH_MODIFIED=0
TMP_DIR=""
STAGED_BIN=""
RC_TMP=""

fail() {
  printf '[SmartMCP] Error: %s\n' "$1" >&2
  exit 1
}

info() {
  printf '[SmartMCP] %s\n' "$1"
}

is_truthy() {
  case "${1:-}" in
    1|true|TRUE|True|yes|YES|Yes) return 0 ;;
    *) return 1 ;;
  esac
}

usage() {
  printf 'SmartMCP Bridge installer for macOS and Linux\n\n'
  printf 'Usage:\n'
  printf '  curl -fsSL https://smartmcp.app/install.sh | sh\n'
  printf '  curl -fsSL https://smartmcp.app/install.sh | sh -s -- [options]\n\n'
  printf 'Options:\n'
  printf '  --dry-run       Print resolved platform archive, release URL, target path,\n'
  printf '                  and PATH/shell plan without downloading or writing files.\n'
  printf '  --modify-path   Opt-in idempotent PATH update in ~/.zshrc (respecting ZDOTDIR),\n'
  printf '                  ~/.bash_profile (macOS bash), or ~/.bashrc. Never modifies shell\n'
  printf '                  profiles by default.\n'
  printf '  -h, --help      Show this help message and exit.\n\n'
  printf 'Environment variables:\n'
  printf '  SMARTMCP_BRIDGE_VERSION  Pin a release tag (e.g. v1.0.0); default: latest\n'
  printf '  SMARTMCP_INSTALL_DIR     Target install directory; default: ~/.local/bin\n'
  printf '  SMARTMCP_MODIFY_PATH=1   Same as --modify-path\n'
  printf '  SMARTMCP_VERIFY_COSIGN=1 Require Sigstore Cosign OIDC verification of\n'
  printf '                           SHA256SUMS.txt against SHA256SUMS.txt.sigstore.json\n'
}

if is_truthy "${SMARTMCP_MODIFY_PATH:-}"; then
  MODIFY_PATH=1
fi

if is_truthy "${SMARTMCP_VERIFY_COSIGN:-}"; then
  VERIFY_COSIGN=1
fi

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      ;;
    --modify-path)
      MODIFY_PATH=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      if [ "$#" -gt 0 ]; then
        fail "Unexpected argument '$1'. Run with --help for usage."
      fi
      break
      ;;
    *)
      fail "Unknown option '$1'. Run with --help for usage."
      ;;
  esac
  shift
done

if [ -n "${SMARTMCP_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="${SMARTMCP_INSTALL_DIR}"
else
  [ -n "${HOME:-}" ] || fail "HOME is not set; specify SMARTMCP_INSTALL_DIR explicitly."
  INSTALL_DIR="${HOME}/.local/bin"
fi

case "${INSTALL_DIR}" in
  /) ;;
  *) INSTALL_DIR="${INSTALL_DIR%/}" ;;
esac

detect_archive() {
  OS="$(uname -s 2>/dev/null || printf unknown)"
  ARCH="$(uname -m 2>/dev/null || printf unknown)"

  case "${OS}" in
    Darwin)
      case "${ARCH}" in
        arm64|aarch64)
          printf 'smartmcp-bridge-macos-arm64.tar.gz'
          ;;
        x86_64|amd64)
          # Prefer native arm64 on Apple Silicon even when invoked inside a Rosetta 2 shell
          # (official Apple sysctl.proc_translated check; matches rustup and Homebrew).
          if command -v sysctl >/dev/null 2>&1 \
            && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf 0)" = "1" ]; then
            printf 'smartmcp-bridge-macos-arm64.tar.gz'
          else
            printf 'smartmcp-bridge-macos-x64.tar.gz'
          fi
          ;;
        *)
          fail "Unsupported macOS architecture '${ARCH}'. Supported: arm64, x86_64."
          ;;
      esac
      ;;
    Linux)
      case "${ARCH}" in
        x86_64|amd64)
          printf 'smartmcp-bridge-linux-x64.tar.gz'
          ;;
        *)
          fail "Unsupported Linux architecture '${ARCH}'. Prebuilt Linux binaries target x86_64."
          ;;
      esac
      ;;
    *)
      fail "Unsupported operating system '${OS}'. Use https://smartmcp.app/install.ps1 on Windows."
      ;;
  esac
}

resolve_base_url() {
  if [ -z "${VERSION}" ] || [ "${VERSION}" = "latest" ]; then
    printf 'https://github.com/%s/releases/latest/download' "${REPO}"
    return
  fi

  case "${VERSION}" in
    *[!0-9A-Za-z._-]*|*..*|-*|.*)
      fail "Invalid SMARTMCP_BRIDGE_VERSION '${VERSION}'. Expected semantic version such as v1.0.0."
      ;;
  esac

  case "${VERSION}" in
    v*) TAG="${VERSION}" ;;
    *)  TAG="v${VERSION}" ;;
  esac

  printf 'https://github.com/%s/releases/download/%s' "${REPO}" "${TAG}"
}

download_file() {
  URL="$1"
  DEST="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 "${URL}" -o "${DEST}" \
      || fail "Failed to download ${URL}"
  elif command -v wget >/dev/null 2>&1; then
    if wget --help 2>&1 | grep -q -- '--https-only'; then
      wget --https-only --secure-protocol=TLSv1_2 -q -O "${DEST}" "${URL}" \
        || fail "Failed to download ${URL}"
    else
      wget -q -O "${DEST}" "${URL}" || fail "Failed to download ${URL}"
    fi
  else
    fail "Either 'curl' or 'wget' is required to download ${BINARY_NAME}."
  fi
}

compute_sha256() {
  FILE="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${FILE}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${FILE}" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "${FILE}" | awk '{print tolower($NF)}'
  else
    fail "Cannot verify archive integrity: install sha256sum, shasum, or openssl."
  fi
}

extract_expected_sha256() {
  SUMS_FILE="$1"
  TARGET_NAME="$2"
  awk -v target="${TARGET_NAME}" '
    {
      file = $2
      sub(/^\*/, "", file)
      if (file == target) {
        print tolower($1)
        exit
      }
    }
  ' "${SUMS_FILE}"
}

validate_sha256_hex() {
  HASH="$1"
  if [ "${#HASH}" -ne 64 ]; then
    return 1
  fi
  case "${HASH}" in
    *[!0-9a-f]*) return 1 ;;
    *) return 0 ;;
  esac
}

check_homebrew_symlink() {
  TARGET_BIN="${INSTALL_DIR}/${BINARY_NAME}"
  if [ -L "${TARGET_BIN}" ]; then
    LINK_TARGET=""
    if command -v readlink >/dev/null 2>&1; then
      LINK_TARGET="$(readlink "${TARGET_BIN}" 2>/dev/null || true)"
    fi
    if [ -z "${LINK_TARGET}" ]; then
      LINK_TARGET="$(ls -ld "${TARGET_BIN}" 2>/dev/null || true)"
    fi
    case "${LINK_TARGET}" in
      */Cellar/*)
        fail "Refusing to overwrite Homebrew-managed symlink '${TARGET_BIN}' (-> ${LINK_TARGET}). Run 'brew upgrade smartmcp-bridge' instead, or set SMARTMCP_INSTALL_DIR to a non-Homebrew path."
        ;;
    esac
  fi
}

resolve_shell_rc_file() {
  DETECTED_SHELL="${SHELL:-}"
  DETECTED_OS="$(uname -s 2>/dev/null || printf unknown)"
  case "${DETECTED_SHELL}" in
    */zsh|zsh)
      ZDOT_BASE="${ZDOTDIR:-${HOME:-}}"
      if [ -z "${ZDOT_BASE}" ]; then
        printf ''
        return 0
      fi
      case "${ZDOT_BASE}" in
        /) printf '/.zshrc' ;;
        *) printf '%s/.zshrc' "${ZDOT_BASE%/}" ;;
      esac
      ;;
    */bash|bash)
      HOME_BASE="${HOME:-}"
      if [ -z "${HOME_BASE}" ]; then
        printf ''
        return 0
      fi
      case "${HOME_BASE}" in
        /)
          BASH_PROFILE='/.bash_profile'
          BASH_RC='/.bashrc'
          ;;
        *)
          BASH_PROFILE="${HOME_BASE%/}/.bash_profile"
          BASH_RC="${HOME_BASE%/}/.bashrc"
          ;;
      esac
      if [ "${DETECTED_OS}" = "Darwin" ]; then
        if [ -f "${BASH_PROFILE}" ] || [ ! -f "${BASH_RC}" ]; then
          printf '%s' "${BASH_PROFILE}"
        else
          printf '%s' "${BASH_RC}"
        fi
      else
        printf '%s' "${BASH_RC}"
      fi
      ;;
    "")
      if [ "${DETECTED_OS}" = "Darwin" ]; then
        ZDOT_BASE="${ZDOTDIR:-${HOME:-}}"
        if [ -z "${ZDOT_BASE}" ]; then
          printf ''
          return 0
        fi
        case "${ZDOT_BASE}" in
          /) printf '/.zshrc' ;;
          *) printf '%s/.zshrc' "${ZDOT_BASE%/}" ;;
        esac
      else
        printf ''
      fi
      ;;
    *)
      printf ''
      ;;
  esac
}

modify_shell_path() {
  RC_FILE="$(resolve_shell_rc_file)"
  if [ -z "${RC_FILE}" ]; then
    info "Unrecognized shell '${SHELL:-unknown}'; add ${INSTALL_DIR} to your PATH manually:"
    printf '  export PATH="%s:$PATH"\n' "${INSTALL_DIR}"
    return 0
  fi

  if [ -L "${RC_FILE}" ]; then
    fail "Refusing to modify symlinked shell profile '${RC_FILE}'."
  fi

  if [ -e "${RC_FILE}" ] && [ ! -f "${RC_FILE}" ]; then
    fail "Refusing to modify non-regular shell profile '${RC_FILE}'."
  fi

  if [ -f "${RC_FILE}" ] && grep -Fq '# >>> smartmcp-bridge >>>' "${RC_FILE}"; then
    info "PATH entry already present in ${RC_FILE}; skipping duplicate update."
    PATH_MODIFIED=1
    return 0
  fi

  NL="$(printf '\n_')"
  NL="${NL%_}"
  case "${INSTALL_DIR}" in
    *"${NL}"*|*\"*|*\`*|*\$*|*\\*|*:*)
      fail "Refusing to write SMARTMCP_INSTALL_DIR with unsafe characters to '${RC_FILE}'."
      ;;
  esac

  RC_DIR="$(dirname "${RC_FILE}")"
  mkdir -p "${RC_DIR}"
  RC_TMP="$(mktemp "${RC_DIR}/.smartmcp-rc.XXXXXX")"

  if [ -f "${RC_FILE}" ]; then
    cat "${RC_FILE}" > "${RC_TMP}"
    if [ -s "${RC_TMP}" ] && [ -n "$(tail -c 1 "${RC_TMP}" 2>/dev/null || true)" ]; then
      printf '\n' >> "${RC_TMP}"
    fi
    if [ -s "${RC_TMP}" ]; then
      printf '\n' >> "${RC_TMP}"
    fi
  fi

  printf '# >>> smartmcp-bridge >>>\nexport PATH="%s:$PATH"\n# <<< smartmcp-bridge <<<\n' "${INSTALL_DIR}" >> "${RC_TMP}"

  RC_MODE=""
  if [ -f "${RC_FILE}" ]; then
    RC_MODE="$(stat -c '%a' "${RC_FILE}" 2>/dev/null || stat -f '%Lp' "${RC_FILE}" 2>/dev/null || true)"
  fi
  case "${RC_MODE}" in
    [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
      chmod "${RC_MODE}" "${RC_TMP}"
      ;;
    *)
      chmod 0644 "${RC_TMP}"
      ;;
  esac

  mv -f "${RC_TMP}" "${RC_FILE}"
  RC_TMP=""
  PATH_MODIFIED=1
  info "Updated PATH in ${RC_FILE}. Restart your shell or run: source \"${RC_FILE}\""
}

ARCHIVE="$(detect_archive)"
BASE_URL="$(resolve_base_url)"
TARGET_BIN="${INSTALL_DIR}/${BINARY_NAME}"
RC_FILE="$(resolve_shell_rc_file)"

if [ "${DRY_RUN}" -eq 1 ]; then
  info "Dry run (no files downloaded or modified):"
  printf '  Archive:       %s\n' "${ARCHIVE}"
  printf '  Release URL:   %s/%s\n' "${BASE_URL}" "${ARCHIVE}"
  printf '  Checksums URL: %s/SHA256SUMS.txt\n' "${BASE_URL}"
  if [ "${VERIFY_COSIGN}" -eq 1 ]; then
    printf '  Cosign bundle: %s/SHA256SUMS.txt.sigstore.json (required)\n' "${BASE_URL}"
  else
    printf '  Cosign verify: optional (set SMARTMCP_VERIFY_COSIGN=1 to require)\n'
  fi
  printf '  Target path:   %s\n' "${TARGET_BIN}"
  if [ -L "${TARGET_BIN}" ]; then
    DRY_LINK=""
    if command -v readlink >/dev/null 2>&1; then
      DRY_LINK="$(readlink "${TARGET_BIN}" 2>/dev/null || true)"
    fi
    if [ -z "${DRY_LINK}" ]; then
      DRY_LINK="$(ls -ld "${TARGET_BIN}" 2>/dev/null || true)"
    fi
    case "${DRY_LINK}" in
      */Cellar/*)
        printf '  Homebrew note: %s points into /Cellar/; live install will refuse to overwrite it\n' "${TARGET_BIN}"
        ;;
    esac
  fi
  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*)
      printf '  PATH status:   %s is already on PATH\n' "${INSTALL_DIR}"
      ;;
    *)
      printf '  PATH status:   %s is not currently on PATH\n' "${INSTALL_DIR}"
      ;;
  esac
  if [ "${MODIFY_PATH}" -eq 1 ]; then
    if [ -n "${RC_FILE}" ]; then
      if [ -L "${RC_FILE}" ]; then
        printf '  Shell plan:    would fail closed (symlinked profile %s)\n' "${RC_FILE}"
      elif [ -f "${RC_FILE}" ] && grep -Fq '# >>> smartmcp-bridge >>>' "${RC_FILE}"; then
        printf '  Shell plan:    %s already contains # >>> smartmcp-bridge >>> (no-op)\n' "${RC_FILE}"
      else
        printf '  Shell plan:    would append PATH block to %s\n' "${RC_FILE}"
      fi
    else
      printf '  Shell plan:    unrecognized shell (%s); would print manual export PATH instructions\n' "${SHELL:-unknown}"
    fi
  else
    if [ -n "${RC_FILE}" ]; then
      printf '  Shell plan:    no rc file changes (pass --modify-path to update %s)\n' "${RC_FILE}"
    else
      printf '  Shell plan:    no rc file changes (pass --modify-path for supported shells)\n'
    fi
  fi
  exit 0
fi

command -v tar >/dev/null 2>&1 || fail "'tar' is required to extract ${BINARY_NAME}."
command -v awk >/dev/null 2>&1 || fail "'awk' is required to verify checksums."
if [ "${VERIFY_COSIGN}" -eq 1 ]; then
  command -v cosign >/dev/null 2>&1 || fail "SMARTMCP_VERIFY_COSIGN=1 requires 'cosign' on PATH."
fi

check_homebrew_symlink

cleanup() {
  if [ -n "${STAGED_BIN}" ] && [ -f "${STAGED_BIN}" ]; then
    rm -f "${STAGED_BIN}"
  fi
  if [ -n "${RC_TMP}" ] && [ -f "${RC_TMP}" ]; then
    rm -f "${RC_TMP}"
  fi
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

TMP_BASE="${TMPDIR:-/tmp}"
case "${TMP_BASE}" in
  /) TMP_DIR="$(mktemp -d "/smartmcp-bridge.XXXXXX")" ;;
  *) TMP_DIR="$(mktemp -d "${TMP_BASE%/}/smartmcp-bridge.XXXXXX")" ;;
esac

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"
EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}"

info "Downloading ${ARCHIVE} (${VERSION})..."
download_file "${BASE_URL}/${ARCHIVE}" "${ARCHIVE_PATH}"

info "Downloading SHA256SUMS.txt for integrity verification..."
download_file "${BASE_URL}/SHA256SUMS.txt" "${SUMS_PATH}"

if [ "${VERIFY_COSIGN}" -eq 1 ]; then
  BUNDLE_PATH="${TMP_DIR}/SHA256SUMS.txt.sigstore.json"
  info "Downloading SHA256SUMS.txt.sigstore.json for Sigstore Cosign verification..."
  download_file "${BASE_URL}/SHA256SUMS.txt.sigstore.json" "${BUNDLE_PATH}"
  cosign verify-blob \
    --bundle "${BUNDLE_PATH}" \
    --certificate-oidc-issuer "${COSIGN_OIDC_ISSUER}" \
    --certificate-identity-regexp "${COSIGN_IDENTITY_REGEXP}" \
    "${SUMS_PATH}" >/dev/null \
    || fail "Cosign signature verification failed for SHA256SUMS.txt."
  info "Sigstore Cosign OIDC signature verified for SHA256SUMS.txt."
else
  info "Tip: set SMARTMCP_VERIFY_COSIGN=1 to require Sigstore Cosign OIDC verification of SHA256SUMS.txt."
fi

EXPECTED_SHA="$(extract_expected_sha256 "${SUMS_PATH}" "${ARCHIVE}")"
if ! validate_sha256_hex "${EXPECTED_SHA}"; then
  fail "Refusing to extract: no valid SHA-256 entry for '${ARCHIVE}' in SHA256SUMS.txt."
fi

ACTUAL_SHA="$(compute_sha256 "${ARCHIVE_PATH}")"
if ! validate_sha256_hex "${ACTUAL_SHA}"; then
  fail "Refusing to extract: failed to compute SHA-256 digest for ${ARCHIVE}."
fi

if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  fail "SHA-256 checksum mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})."
fi
info "SHA-256 verified (${ACTUAL_SHA})."

tar -xzf "${ARCHIVE_PATH}" -C "${EXTRACT_DIR}"
EXTRACTED_BIN="${EXTRACT_DIR}/${BINARY_NAME}"
if [ ! -f "${EXTRACTED_BIN}" ] || [ -L "${EXTRACTED_BIN}" ]; then
  fail "Downloaded archive did not contain expected binary '${BINARY_NAME}'."
fi

check_homebrew_symlink
mkdir -p "${INSTALL_DIR}"
STAGED_BIN="${INSTALL_DIR}/.${BINARY_NAME}.tmp.$$"
cp "${EXTRACTED_BIN}" "${STAGED_BIN}"
chmod 0755 "${STAGED_BIN}"
mv -f "${STAGED_BIN}" "${INSTALL_DIR}/${BINARY_NAME}"
STAGED_BIN=""

INSTALLED_VERSION="$("${INSTALL_DIR}/${BINARY_NAME}" --version 2>/dev/null || printf '%s' "${BINARY_NAME}")"
info "Installed ${INSTALLED_VERSION} -> ${INSTALL_DIR}/${BINARY_NAME}"

if [ "${MODIFY_PATH}" -eq 1 ]; then
  modify_shell_path
fi

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    if [ "${PATH_MODIFIED}" -eq 0 ]; then
      printf '\n'
      info "Add ${INSTALL_DIR} to your PATH to run '${BINARY_NAME}' directly:"
      printf '  export PATH="%s:$PATH"\n' "${INSTALL_DIR}"
      printf '  # Persist in ~/.zshrc (or ~/.bash_profile / ~/.bashrc), or re-run with:\n'
      printf '  #   curl -fsSL https://smartmcp.app/install.sh | sh -s -- --modify-path\n'
    fi
    ;;
esac

printf '\nShell completions (zsh — place after compinit in ~/.zshrc):\n'
printf '  eval "$(smartmcp-bridge completions zsh)"\n'
printf '  # Or write _smartmcp-bridge into a directory on your $fpath\n'

printf '\nNext steps:\n'
printf '  1. Sign in to SmartMCP Cloud:\n'
printf '       smartmcp-bridge login\n'
printf '  2. Connect a loopback-only OAuth provider (for example Canva):\n'
printf '       smartmcp-bridge connect-oauth --server-id <server-uuid>\n'
printf '  3. Bridge any local stdio MCP server (npx, uvx, Python, Node):\n'
printf '       smartmcp-bridge proxy --server-id <server-uuid> -- <command> [args...]\n'
