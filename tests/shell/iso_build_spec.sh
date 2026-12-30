#shellcheck shell=sh
# The install ISO build (image/iso/build.sh), with the container engine, skopeo and xorriso replaced by stubs on PATH
# that log their arguments and answer from FAKE_* variables. A real build is the release's (task 7).

Describe 'image/iso/build.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  amd64=sha256:72eff027c5d62dc482c74b7a2b76af29bc870d13b1a54263b8e8ff1eb437adb9
  arm64=sha256:099877444417b22657821920a624e5d833a4a97e9b4f482d955bc0e8b620ae4e
  index=sha256:3e1a1d6b0b7e5c2f6e0a9a4c4b2d8f1e7c6a5b4d3c2b1a0f9e8d7c6b5a4f3e2d

  setup() {
    work=$(mktemp -d)
    mkdir "$work/bin" "$work/out"
    log=$work/log
    # The engine: butane (render.sh), create/cp/rm (os-release), and coreos-installer in the release's image.
    cat >"$work/bin/podman" <<'EOF'
#!/bin/sh
echo "podman $*" >>"$FAKE_LOG"
case " $* " in
*" --strict "*) cat >/dev/null; echo '{"ignition":{"version":"3.5.0"}}'; exit ;;
*" sh -c "*)
  # The script for the container, on the work directory, with the stand-ins for its tools.
  for v; do case $v in *:/w:z) w=${v%:/w:z} ;; esac; done
  for script; do :; done
  mkdir "$w/tmp"
  echo VERSION_ID=44 >"$w/version"
  exec sh -c "$(printf '%s' "$script" | sed "s|/tmp/|$w/tmp/|g; s|/usr/lib/os-release|$w/version|; s|/w/|$w/|g")" ;;
esac
case $1 in
create) echo ctr1; exit ;;
cp) case $2 in
  */SOURCES.txt) [ -z "${FAKE_NO_SOURCES:-}" ] && echo 'the source is there' >"$3" || exit 125 ;;
  *) printf '%b' "$FAKE_OSRELEASE" >"$3" ;;
  esac; exit ;;
rm) exit ;;
esac
w=; while [ $# -gt 0 ]; do case $1 in -v) w=${2%%:*}; shift ;; coreos-installer) shift; break ;; esac; shift; done
case "$1 $2" in
"download --image-url") [ -n "${FAKE_NO_DOWNLOAD:-}" ] || : >"$w/${3##*/}" ;;
"iso customize") truncate -s "${FAKE_SIZE:-1000}" "$w/out.iso"; echo "$*" >"$w/customized" ;;
"iso ignition") src=$(gzip -c "${FAKE_IGN:-$w/live.ign}" | base64 -w0)
  printf '{"ignition":{"version":"3.5.0","config":{"merge":[{"compression":"gzip","source":"data:;base64,%s"}]}}}\n' "$src" ;;
"iso kargs") echo "${FAKE_KARGS:-rw coreos.liveiso=x console=ttyAMA0,115200n8 systemd.show_status=false loglevel=3}" ;;
esac
EOF
    cat >"$work/bin/skopeo" <<'EOF'
#!/bin/sh
echo "skopeo $*" >>"$FAKE_LOG"
case "$1 $2" in
"inspect --config") case $3 in *"$FAKE_AMD64"*) echo '{"architecture":"amd64"}' ;; *) echo "{\"architecture\":\"$FAKE_ARCH\"}" ;; esac ;;
"inspect --raw") echo "{\"manifests\":[{\"digest\":\"$FAKE_LISTED\"},{\"digest\":\"$FAKE_AMD64\"}]}" ;;
"copy --quiet")
  d=$(mktemp -d); echo "$FAKE_INDEX" >"$d/index.json"
  tar -cf "${5#oci-archive:}" -C "$d" index.json; rm -r "$d" ;;
esac
EOF
    cat >"$work/bin/xorriso" <<'EOF'
#!/bin/sh
echo "xorriso $*" >>"$FAKE_LOG"
case " $* " in
*" -pvd_info "*) echo "Volume Id    : $FAKE_VOLUME" ;;
*" -extract /isolinux/ldlinux.c32 "*) [ -n "${FAKE_SYSLINUX:-}" ] && echo "$FAKE_SYSLINUX" >"$7" || exit 5 ;;
*" /SOURCES.txt "*) : >"$4"; cp "${4%/*}/SOURCES.txt" "$FAKE_LOG.sources" ;;
*) : >"$4" ;;
esac
EOF
    # Fedora's repositories hold two builds of syslinux for each release; a package is a file with its name.
    cat >"$work/bin/dnf" <<'EOF'
#!/bin/sh
case "$*" in
"-q --releasever="*" repoquery syslinux-nonlinux") r=${2#*=}; echo "syslinux-1.fc$r syslinux-2.fc$r" ;;
"-q -y --releasever="*" download --destdir "*)
  d=$6; shift 6; mkdir "$d"
  for p; do echo "$p" >"$d/$p.rpm"; done ;;
*) exit 1 ;;
esac
EOF
    printf '#!/bin/sh\ncat "$1"\n' >"$work/bin/rpm2cpio"
    printf '#!/bin/sh\ncat\n' >"$work/bin/cpio"
    printf '#!/bin/sh\nfor f; do :; done\ncat "$f"\n' >"$work/bin/rpm"
    chmod +x "$work/bin/"*
    PATH=$work/bin:$PATH
    export FAKE_LOG="$log" FAKE_AMD64="$amd64" FAKE_ARCH=arm64 FAKE_LISTED="$arm64" FAKE_VOLUME=fedora-coreos-44.20261023.3.1
    export FAKE_OSRELEASE="NAME=\"Andaru\"\nRELEASE_TYPE=stable\nOSTREE_VERSION='44.20261023.3.1'\n"
    export FAKE_INDEX="{\"manifests\":[{\"digest\":\"$arm64\"}]}"
  }
  cleanup() { rm -rf "$work"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  build() { sh "$root/image/iso/build.sh" ghcr.io/andaru-project/andaru stable "${DIGEST:-$arm64}" "${ARCH:-aarch64}" "$amd64" "$index" "$work/out/a.iso"; }

  It 'builds an ISO from the signed live ISO, the archive and the live config'
    When call build
    The status should be success
    The line 1 of output should equal 'build.sh: Fedora CoreOS 44.20261023.3.1 (stable), aarch64'
    The output should include "build.sh: $work/out/a.iso (1000 bytes)"
    The path "$work/out/a.iso" should be file
    The contents of file "$log" should include "coreos-installer download --image-url https://builds.coreos.fedoraproject.org/prod/streams/stable/builds/44.20261023.3.1/aarch64/fedora-coreos-44.20261023.3.1-live-iso.aarch64.iso --directory /w"
    The contents of file "$log" should include "--live-karg-append console=ttyAMA0,115200n8 --live-karg-append systemd.show_status=false --live-karg-append loglevel=3"
    The contents of file "$log" should include "skopeo inspect --raw docker://ghcr.io/andaru-project/andaru@$index"
    # The image's own andaru, for the installer's password hash.
    The contents of file "$log" should include "podman cp ctr1:/usr/bin/andaru "
    The contents of file "$log" should include "/andaru /andaru -map "
    # Where the source of what is on it is.
    The contents of file "$log" should include "/SOURCES.txt /SOURCES.txt -boot_image any replay"
  End

  It 'refuses a digest with a second line'
    DIGEST="$arm64
x"
    When call build
    The status should be failure
    The error should start with 'build.sh: bad digest'
  End
  It 'refuses an unknown architecture'
    ARCH=riscv64
    When call build
    The status should be failure
    The error should equal 'build.sh: bad arch riscv64'
  End
  It 'refuses an output that is a directory'
    When run sh "$root/image/iso/build.sh" ghcr.io/andaru-project/andaru stable "$arm64" aarch64 "$amd64" "$index" "$work/out"
    The status should be failure
    The error should equal "build.sh: $work/out must be a file in an existing directory"
  End
  It 'checks the repository before it downloads anything'
    When run sh "$root/image/iso/build.sh" -x/andaru stable "$arm64" aarch64 "$amd64" "$index" "$work/out/a.iso"
    The status should be failure
    The error should equal 'render.sh: bad image: -x/andaru'
    The contents of file "$log" should not include skopeo
  End
  It "refuses a digest that is not ARCH's image"
    ARCH=x86_64
    When call build
    The status should be failure
    The error should equal "build.sh: $arm64 is not the amd64 image"
  End
  It 'refuses an amd64 digest that is not the amd64 image'
    export FAKE_AMD64=sha256:1111111111111111111111111111111111111111111111111111111111111111
    When call build
    The status should be failure
    The error should equal "build.sh: $amd64 is not the amd64 image"
  End
  It 'names a registry it cannot read'
    printf '#!/bin/sh\nexit 1\n' >"$work/bin/skopeo"
    When call build
    The status should be failure
    The error should equal "build.sh: cannot read ghcr.io/andaru-project/andaru@$index"
  End
  It 'refuses a digest the index does not list'
    export FAKE_LISTED=sha256:0000000000000000000000000000000000000000000000000000000000000000
    When call build
    The status should be failure
    The error should equal "build.sh: ghcr.io/andaru-project/andaru@$index does not list $arm64"
  End
  It "never runs the image's os-release"
    export FAKE_OSRELEASE="RELEASE_TYPE=stable\nOSTREE_VERSION=\"\$(touch $work/ran)44.20261023.3.1\"\n"
    When call build
    The status should be failure
    The error should start with "build.sh: the image's OSTREE_VERSION is"
    The path "$work/ran" should not be exist
  End
  It "takes the stream from the build ID, not RELEASE_TYPE"
    export FAKE_OSRELEASE="RELEASE_TYPE=stable\nOSTREE_VERSION=44.20261023.2.1\n" FAKE_VOLUME=fedora-coreos-44.20261023.2.1
    When call build
    The status should be success
    The line 1 of output should equal 'build.sh: Fedora CoreOS 44.20261023.2.1 (testing), aarch64'
    The contents of file "$log" should include "/prod/streams/testing/builds/44.20261023.2.1/aarch64/"
  End
  It 'takes next from a build ID on next'
    export FAKE_OSRELEASE="OSTREE_VERSION=44.20261023.1.1\n" FAKE_VOLUME=fedora-coreos-44.20261023.1.1
    When call build
    The status should be success
    The line 1 of output should equal 'build.sh: Fedora CoreOS 44.20261023.1.1 (next), aarch64'
    The output should include 'a.iso'
  End
  It 'refuses a build ID that names no stream'
    export FAKE_OSRELEASE="OSTREE_VERSION=44.20261023.9.1\n"
    When call build
    The status should be failure
    The error should equal "build.sh: the image's OSTREE_VERSION 44.20261023.9.1 names no Fedora CoreOS stream"
  End
  It 'stops when the download wrote nothing'
    export FAKE_NO_DOWNLOAD=1
    When call build
    The status should be failure
    The output should include 'Fedora CoreOS'
    The error should equal 'build.sh: coreos-installer did not download fedora-coreos-44.20261023.3.1-live-iso.aarch64.iso'
  End
  Describe 'puts the notice of the image, and the syslinux the x86_64 ISO starts with, on the ISO:'
    Parameters
      syslinux-2.fc44
      syslinux-1.fc44
      syslinux-1.fc43
    End
    It "$1"
      x86_64() {
        export FAKE_SYSLINUX="$1" FAKE_INDEX="{\"manifests\":[{\"digest\":\"$amd64\"}]}"
        ARCH=x86_64 DIGEST=$amd64
        build >/dev/null
      }
      export FAKE_KARGS='console=ttyS0,115200n8 systemd.show_status=false loglevel=3'
      When call x86_64 "$1"
      The status should be success
      The contents of file "$log.sources" should equal "the source is there
$1"
    End
  End
  It 'puts the notice alone on the aarch64 ISO'
    aarch64() { build >/dev/null; }
    When call aarch64
    The status should be success
    The contents of file "$log.sources" should equal 'the source is there'
  End
  It 'refuses an x86_64 live ISO without isolinux'
    export ARCH=x86_64 DIGEST="$amd64"
    When run build
    The status should equal 1
    The output should be present
    The error should include 'live-iso.x86_64.iso has no isolinux/ldlinux.c32'
  End
  It 'refuses an x86_64 live ISO with a syslinux it cannot name'
    export ARCH=x86_64 DIGEST="$amd64" FAKE_SYSLINUX=syslinux-1.fc42
    When run build
    The status should equal 1
    The output should be present
    The error should include "build.sh: no syslinux of Fedora is the one on fedora-coreos-44.20261023.3.1-live-iso.x86_64.iso"
  End
  It 'refuses an image that does not say where its source is'
    export FAKE_NO_SOURCES=1
    When run build
    The status should not equal 0
    The path "$work/out/a.iso" should not be exist
  End
  It 'refuses a live ISO whose volume ID names another build'
    export FAKE_VOLUME=fedora-coreos-44.20260101.3.0
    When call build
    The status should be failure
    The output should include 'Fedora CoreOS'
    The error should include "volume ID is 'fedora-coreos-44.20260101.3.0', not fedora-coreos-44.20261023.3.1"
  End
  It 'refuses an archive holding more than the digest'
    export FAKE_INDEX="{\"manifests\":[{\"digest\":\"$arm64\"},{\"digest\":\"$amd64\"}]}"
    When call build
    The status should be failure
    The output should include 'Fedora CoreOS'
    The error should equal "build.sh: the archive does not hold exactly $arm64"
  End
  It 'refuses an ISO carrying another live config'
    echo '{"ignition":{"version":"3.5.0"},"passwd":{}}' >"$work/other.ign"
    export FAKE_IGN=$work/other.ign
    When call build
    The status should be failure
    The output should include 'Fedora CoreOS'
    The error should equal 'build.sh: the ISO does not carry the rendered live config'
  End
  It 'refuses an ISO without every kernel argument'
    export FAKE_KARGS='rw console=ttyAMA0,115200n8 systemd.show_status=false'
    When call build
    The status should be failure
    The output should include 'Fedora CoreOS'
    The error should equal 'build.sh: the ISO'"'"'s kernel arguments lack loglevel=3'
  End
  It 'refuses an ISO of 2 GiB, which GitHub would not take'
    export FAKE_SIZE=2147483648
    When call build
    The status should be failure
    The output should include 'Fedora CoreOS'
    The error should equal 'build.sh: the ISO is 2147483648 bytes; GitHub takes under 2147483648'
    The path "$work/out/a.iso" should not be exist
  End
End
