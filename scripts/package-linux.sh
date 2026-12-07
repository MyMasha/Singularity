#!/usr/bin/env bash
# Package Singularity Browser for Debian, Ubuntu, Linux Mint (.deb) and Bazzite / Fedora Atomic (.rpm).
# Usage: scripts/package-linux.sh <binary_path> <version> <output_dir>
set -euo pipefail
umask 022

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 <binary_path> <version> <output_dir>" >&2
  exit 2
fi

RAW_BIN_PATH="$1"
RAW_VER="$2"
RAW_OUT_DIR="$3"

if [ -z "${RAW_BIN_PATH}" ] || [ -z "${RAW_VER}" ] || [ -z "${RAW_OUT_DIR}" ]; then
  echo "Usage: $0 <binary_path> <version> <output_dir>" >&2
  exit 2
fi

VERSION="${RAW_VER#v}"
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*|\.[0-9A-Za-z]+)?$ ]]; then
  echo "[ERROR] Invalid version '${RAW_VER}' (expected X.Y.Z or X.Y.Z-prerelease)." >&2
  exit 1
fi
if [[ "${VERSION}" == *-* ]]; then
  RPM_BASE="${VERSION%%-*}"
  RPM_PRE="${VERSION#*-}"
  RPM_VERSION="${RPM_BASE}~${RPM_PRE//-/.}"
else
  RPM_VERSION="${VERSION}"
fi

for required_cmd in dpkg-deb rpmbuild install awk du find mktemp; do
  if ! command -v "${required_cmd}" >/dev/null 2>&1; then
    echo "[ERROR] Required packaging tool not found in PATH: ${required_cmd}" >&2
    exit 1
  fi
done

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
ICON_SRC="${REPO_ROOT}/assets/logo.png"

if [ ! -f "${RAW_BIN_PATH}" ] || [ ! -r "${RAW_BIN_PATH}" ] || [ ! -s "${RAW_BIN_PATH}" ]; then
  echo "[ERROR] Binary not found, unreadable, or empty: ${RAW_BIN_PATH}" >&2
  exit 1
fi
if [ ! -f "${ICON_SRC}" ] || [ ! -r "${ICON_SRC}" ]; then
  echo "[ERROR] Icon not found or unreadable: ${ICON_SRC}" >&2
  exit 1
fi

BIN_DIR="$(cd -- "$(dirname -- "${RAW_BIN_PATH}")" && pwd)"
BIN_PATH="${BIN_DIR}/$(basename -- "${RAW_BIN_PATH}")"

mkdir -p -- "${RAW_OUT_DIR}"
OUT_DIR="$(cd -- "${RAW_OUT_DIR}" && pwd)"

WORK_DIR="$(mktemp -d)"
pids=()
cleanup() {
  local pid
  for pid in "${pids[@]+"${pids[@]}"}"; do
    kill "${pid}" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ -n "${WORK_DIR:-}" ] && [ -d "${WORK_DIR}" ]; then
    rm -rf -- "${WORK_DIR}"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

DESKTOP_ENTRY="[Desktop Entry]
Type=Application
Name=Singularity Browser
GenericName=Web Browser
Comment=Privacy-first desktop browser written in Rust
Exec=/usr/bin/singularity %U
Icon=singularity
Terminal=false
Categories=Network;WebBrowser;
MimeType=text/html;text/xml;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;
StartupNotify=true
"

build_deb() {
  local distro_label="$1"
  local out_file="$2"
  local pkg_root="${WORK_DIR}/deb-${distro_label}"
  local tmp_out="${out_file}.tmp.$$"

  mkdir -p -- \
    "${pkg_root}/DEBIAN" \
    "${pkg_root}/usr/bin" \
    "${pkg_root}/usr/share/applications" \
    "${pkg_root}/usr/share/icons/hicolor/512x512/apps"

  install -m 0755 -- "${BIN_PATH}" "${pkg_root}/usr/bin/singularity"
  printf '%s' "${DESKTOP_ENTRY}" > "${pkg_root}/usr/share/applications/singularity.desktop"
  chmod 0644 -- "${pkg_root}/usr/share/applications/singularity.desktop"
  install -m 0644 -- "${ICON_SRC}" "${pkg_root}/usr/share/icons/hicolor/512x512/apps/singularity.png"

  local installed_kb
  installed_kb="$(du -sk -- "${pkg_root}/usr" | awk '{print $1}')"

  cat > "${pkg_root}/DEBIAN/control" <<EOF
Package: singularity-browser
Version: ${VERSION}
Section: web
Priority: optional
Architecture: amd64
Installed-Size: ${installed_kb}
Maintainer: Singularity Browser Team <https://github.com/MyMasha/Singularity>
Homepage: https://github.com/MyMasha/Singularity
Description: Singularity Browser (${distro_label} build)
 Privacy-first desktop browser written in Rust with encrypted local storage,
 real-time 3D WebGL2 themes, crash-proof session recovery, and native Chrome
 extension support.
EOF

  find "${pkg_root}" -type d -exec chmod 0755 -- {} +
  chmod 0644 -- "${pkg_root}/DEBIAN/control"

  rm -f -- "${tmp_out}"
  if ! dpkg-deb --root-owner-group --build "${pkg_root}" "${tmp_out}"; then
    rm -f -- "${tmp_out}"
    return 1
  fi
  mv -f -- "${tmp_out}" "${out_file}"
  echo "[OK] Built ${out_file}"
}

build_rpm() {
  local out_file="$1"
  local rpm_top="${WORK_DIR}/rpmbuild"
  local tmp_out="${out_file}.tmp.$$"
  mkdir -p -- "${rpm_top}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,tmp}

  cp -- "${BIN_PATH}" "${rpm_top}/SOURCES/singularity"
  cp -- "${ICON_SRC}" "${rpm_top}/SOURCES/singularity.png"
  printf '%s' "${DESKTOP_ENTRY}" > "${rpm_top}/SOURCES/singularity.desktop"

  cat > "${rpm_top}/SPECS/singularity-browser.spec" <<EOF
%global debug_package %{nil}
%global _build_id_links none

Name:           singularity-browser
Version:        ${RPM_VERSION}
Release:        1
Summary:        Privacy-first desktop browser written in Rust (Bazzite / Fedora Atomic)
License:        MPL-2.0
URL:            https://github.com/MyMasha/Singularity
BuildArch:      x86_64
AutoReqProv:    no

%description
Privacy-first desktop browser written in Rust with encrypted local storage,
real-time 3D WebGL2 themes, crash-proof session recovery, and native Chrome
extension support. Built as a self-contained static x86_64 package for Bazzite
and Fedora Atomic desktops.

%install
mkdir -p "%{buildroot}/usr/bin"
mkdir -p "%{buildroot}/usr/share/applications"
mkdir -p "%{buildroot}/usr/share/icons/hicolor/512x512/apps"
install -m 0755 "%{_sourcedir}/singularity" "%{buildroot}/usr/bin/singularity"
install -m 0644 "%{_sourcedir}/singularity.desktop" "%{buildroot}/usr/share/applications/singularity.desktop"
install -m 0644 "%{_sourcedir}/singularity.png" "%{buildroot}/usr/share/icons/hicolor/512x512/apps/singularity.png"

%files
/usr/bin/singularity
/usr/share/applications/singularity.desktop
/usr/share/icons/hicolor/512x512/apps/singularity.png
EOF

  rpmbuild --quiet \
    --define "_topdir ${rpm_top}" \
    --define "_tmppath ${rpm_top}/tmp" \
    -bb "${rpm_top}/SPECS/singularity-browser.spec"
  local built_rpm
  built_rpm="$(find "${rpm_top}/RPMS" -type f -name '*.rpm' -print -quit)"
  if [ -z "${built_rpm}" ] || [ ! -f "${built_rpm}" ]; then
    echo "[ERROR] rpmbuild did not produce an .rpm package" >&2
    return 1
  fi
  rm -f -- "${tmp_out}"
  if ! cp -- "${built_rpm}" "${tmp_out}"; then
    rm -f -- "${tmp_out}"
    return 1
  fi
  mv -f -- "${tmp_out}" "${out_file}"
  echo "[OK] Built ${out_file}"
}

build_deb "Debian" "${OUT_DIR}/Singularity-Debian.deb" &
pids+=("$!")
build_deb "Ubuntu" "${OUT_DIR}/Singularity-Ubuntu.deb" &
pids+=("$!")
build_deb "Mint"   "${OUT_DIR}/Singularity-Mint.deb" &
pids+=("$!")
build_rpm          "${OUT_DIR}/Singularity-Bazzite.rpm" &
pids+=("$!")

pkg_failed=0
for pid in "${pids[@]}"; do
  if ! wait "${pid}"; then
    pkg_failed=1
  fi
done
pids=()
exit "${pkg_failed}"
