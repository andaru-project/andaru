#shellcheck shell=sh
# The release's install gate: when it runs (image/iso/gate/changed.sh) and what it reads from the console
# (image/iso/gate/gate.sh). The install itself needs QEMU with KVM; the release runs it.

Describe 'image/iso/gate/changed.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  setup() {
    repo=$(mktemp -d)
    git_fixture init -q "$repo"
    mkdir -p "$repo/image" "$repo/docs"
    commit docs/a v1
    git_fixture -C "$repo" tag v0.1.0
  }
  cleanup() { rm -rf "$repo"; }
  # commit FILE TEXT: commits FILE with TEXT.
  commit() {
    echo "$2" >"$repo/$1"
    git_fixture -C "$repo" add -A
    git_fixture -C "$repo" -c user.name=t -c user.email=t@example.com commit -qm "$2"
  }
  changed() { cd "$repo" && sh "$root/image/iso/gate/changed.sh" "$@"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'runs the gate with no published release'
    When call changed v0.2.0-a.1 ''
    The output should equal true
  End
  It 'runs the gate when the first-boot path changed since the last published release'
    commit image/a v2
    commit docs/a v3
    When call changed v0.2.0-a.1 v0.1.0
    The output should equal true
  End
  Context 'when only other paths changed'
    Parameters
      v0.2.0-a.1 false
      v0.2.0-b.10 false
      v0.2.0-rc.1 true
      v0.2.0 true
    End
    It "answers $2 for $1"
      commit docs/a v2
      When call changed "$1" v0.1.0
      The output should equal "$2"
    End
  End
  It 'runs the gate when git cannot tell'
    When call changed v0.2.0-a.1 v9.9.9
    The output should equal true
  End
End

# The "Decide" step of release.yml's gate job, run with skopeo answering labels: the last release's, then the new image's.
Describe "the release's comparison of two images"
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"

  labels() { printf '{"Labels":{"com.coreos.inputhash":"%s","andaru.packages":"%s"%s}}' "$1" "$2" "${3:+,\"andaru.pfblockerng\":\"$3\"}"; }
  decide() {
    dir=$(mktemp -d)
    awk '/^        id: decide$/ { step = 1 } step && /^      - name:/ { exit } run { print } step && /^        run: \|$/ { run = 1 }' \
      "$root/.github/workflows/release.yml" >"$dir/run"
    # shellcheck disable=SC2016 # the stub's own
    printf '#!/bin/sh\ncase $4 in *:old) cat "%s/old" ;; *) cat "%s/new" ;; esac\n' "$dir" "$dir" >"$dir/skopeo"
    chmod +x "$dir/skopeo"
    printf '%s' "$1" >"$dir/old"
    printf '%s' "$2" >"$dir/new"
    PATH="$dir:$PATH" IMAGE=x GATE=false PREVIOUS=old INDEX=sha256:1 GITHUB_STEP_SUMMARY=/dev/null GITHUB_OUTPUT="$dir/out" sh "$dir/run" 2>/dev/null
    cat "$dir/out"
    rm -rf "$dir"
  }

  It 'skips the gate for the same base, packages and pfBlockerNG'
    When call decide "$(labels a b c)" "$(labels a b c)"
    The output should equal run=false
  End
  Context 'when one differs or is not known'
    Parameters
      'another base' "$(labels a b c)" "$(labels x b c)"
      'another package set' "$(labels a b c)" "$(labels a x c)"
      'another commit of pfBlockerNG' "$(labels a b c)" "$(labels a b x)"
      'a release without the label' "$(labels a b)" "$(labels a b c)"
      'no such label at all' "$(labels a b)" "$(labels a b)"
    End
    It "runs it for $1"
      When call decide "$2" "$3"
      The output should equal run=true
    End
  End
End

Describe 'image/iso/gate/gate.sh'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  Include "$root/image/iso/gate/gate.sh"
  fp=AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89
  # line KEY ARGS: the engine's console text for KEY, from the catalog it reads, with jq's ARGS filled in.
  line() {
    key=$1
    shift
    jq -r "$@" --arg k "engine.api.console.$key" '.[$k] | gsub("\\{(?<n>[a-z]+)\\}"; $ARGS.named[.n])' "$root/web/src/locales/en.json"
  }

  setup() {
    console=$(mktemp)
    # agetty's redraws, as the serial console carries them: control sequences and carriage returns. An earlier draw
    # comes first, so the last one is what counts.
    printf '\033[H\033[2J%s\r\n%s\r\n' "$(line web --arg urls https://192.168.9.9:8443)" "$(line fingerprint --arg fingerprint "${fp%??}00")" >"$console"
    printf '\033[H\033[2J\033[1m%s\033[0m\r\n%s\r\n' "$(line web --arg urls https://192.168.1.1:8443)" "$(line fingerprint --arg fingerprint "$fp")" >>"$console"
    printf '%s\r\n\r\nandaru login: ' "$(line seedConfirmed)" >>"$console"
  }
  cleanup() { rm -rf "$console" "$console.build" "$console.build.key" "$console.d"; }
  # from READER: READER fed the console.
  from() { "$1" <"$console"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'reads the last URL the console shows'
    When call from console_url
    The output should equal https://192.168.1.1:8443
  End
  It 'reads the last fingerprint the console shows'
    When call from console_fingerprint
    The output should equal "$fp"
  End
  It 'sees the install settings confirmed'
    confirmed() { plain <"$console" | grep -Eq "$CONFIRMED"; }
    When call confirmed
    The status should be success
  End
  It 'reads no fingerprint from a truncated one'
    line fingerprint --arg fingerprint AB:CD >"$console"
    When call from console_fingerprint
    The output should equal ''
  End
  # on_box STATUS: as_root, its command ending with STATUS, on a console that shows a backslash and "c" before it.
  on_box() {
    status=$1
    answer() { :; }
    expect() { :; }
    since() { printf '%s\r\n' 'root@andaru:/run/gate# \cho gate-run=$?' "gate-run=$status"; }
    as_root run 60 true
  }
  It "reads a command's success whatever the console shows before it"
    When call on_box 0
    The status should be success
  End
  It "reads a command's failure"
    When call on_box 1
    The status should be failure
  End
  # payload: the gate's files for the box, unpacked into $console.d; the engine's side of it is TestRenderGateAddon and
  # internal/addon's cache loading.
  payload() {
    box_payload "$root/image/iso/gate" "$console.build" | base64 -d | { mkdir "$console.d" && tar -xz -C "$console.d"; }
    cat=$console.d/catalog
    openssl pkeyutl -verify -rawin -pubin -inkey "$console.d/gate.pub" -in "$cat/catalog.json" -sigfile "$cat/catalog.json.sig" >/dev/null &&
      (cd "$cat" && jq -r '.files[] | "\(.sha256)  \(.path)"' catalog.json | sha256sum -c --quiet &&
        jq -r '.files[] | "\(.size) \(.path)"' catalog.json | while read -r size path; do [ "$(wc -c <"$path")" -eq "$size" ] || exit 1; done) &&
      jq -c '[.formatVersion, .serial, [.files[].path]]' "$cat/catalog.json"
  }
  It 'signs the catalog of its add-on with the key it ships, listing every file'
    When call payload
    The output should equal '[1,1,["gate/i18n/en.json","gate/manifest.json","gate/scripts/gate.star"]]'
    The path "$console.d/addon.sh" should be file
    The path "$console.d/denials.sh" should be file
    The path "$console.d/reset.sh" should be file
    The path "$console.d/update.sh" should be file
    The path "$console.d/var.sh" should be file
  End
  # layered: an OCI layout of one image with one layer, after add_layer; prints whether it printed the image's new
  # digest, its layers' files, and whether the layers' uncompressed digests are the configuration's.
  layered() {
    dir=$console.d
    mkdir -p "$dir/blobs/sha256"
    echo one >"$dir/one"
    tar -C "$dir" -cf "$dir/layer" one
    diff=sha256:$(sha256sum "$dir/layer" | cut -d ' ' -f 1)
    gzip -n "$dir/layer"
    layer=$(blob "$dir" "$dir/layer.gz")
    jq -nc --arg d "$diff" '{architecture: "amd64", rootfs: {type: "layers", diff_ids: [$d]}, history: [{}]}' >"$dir/config"
    config=$(blob "$dir" "$dir/config")
    jq -nc --argjson c "$config" --argjson l "$layer" '{schemaVersion: 2, config: ({mediaType: "c"} + $c), layers: [{mediaType: "l", annotations: {a: "b"}} + $l]}' >"$dir/manifest"
    jq -nc --argjson m "$(blob "$dir" "$dir/manifest")" '{schemaVersion: 2, manifests: [{mediaType: "m"} + $m]}' >"$dir/index.json"
    digest=$(add_layer "$dir" "$@")
    (cd "$dir/blobs/sha256" && for f in *; do echo "$f  $f"; done | sha256sum -c --quiet) || return
    path() { echo "$dir/blobs/$1" | tr : /; }
    jq -c --arg d "$digest" '[.manifests[] | .digest == $d, .mediaType]' "$dir/index.json"
    manifest=$(path "$digest")
    jq -c '[.config.mediaType, (.layers[] | .mediaType, has("annotations"))]' "$manifest"
    for l in $(jq -r '.layers[].digest' "$manifest"); do
      tar -tzf "$(path "$l")" | grep -v '/$'
      echo "sha256:$(gzip -dc "$(path "$l")" | sha256sum | cut -d ' ' -f 1)" >>"$dir/diffs"
    done
    jq -r '.rootfs.diff_ids[]' "$(path "$(jq -r .config.digest "$manifest")")" | cmp - "$dir/diffs" && echo same
  }
  It 'gives an image a layer more, and so another digest'
    When call layered
    The output should equal '[true,"m"]
["c","l",true,"l",false]
one
usr/share/andaru/gate-update
same'
  End
  It 'gives an image that must fail a file more'
    When call layered systemd/system/andaru-engine.service.d/gate.conf '[Service]'
    The output should include usr/lib/systemd/system/andaru-engine.service.d/gate.conf
    The output should end with same
  End
End

Describe 'image/iso/gate/addon.sh check'
  root="${SHELLSPEC_PROJECT_ROOT:-$PWD}"
  # The box's tools, stubbed: ausearch keeps its arguments in $box/args, prints $box/found and exits $box/status.
  setup() {
    box=$(mktemp -d)
    mkdir "$box/bin"
    cp "$root/image/iso/gate/addon.sh" "$root/image/iso/gate/denials.sh" "$box/"
    echo '12/08/26 10:00:00' >"$box/since"
    printf '#!/bin/sh\necho "$*" >"%s/args"\ncat "%s/found" >&2\nexit "$(cat "%s/status")"\n' "$box" "$box" "$box" >"$box/bin/ausearch"
    printf '#!/bin/sh\n' >"$box/bin/semodule"
    cp "$box/bin/semodule" "$box/bin/umount"
    chmod +x "$box/bin/"*
  }
  cleanup() { rm -rf "$box"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  # found STATUS TEXT: what ausearch finds.
  found() {
    echo "$1" >"$box/status"
    printf '%s\n' "$2" >"$box/found"
  }
  check() { PATH="$box/bin:$PATH" sh "$box/addon.sh" check; }
  transition='type=AVC msg=audit(12/08/26 10:00:01.000:1) : avc:  denied  { siginh noatsecure rlimitinh } for pid=1 comm=systemd scontext=system_u:system_r:init_t:s0 tcontext=system_u:system_r:unconfined_service_t:s0 tclass=process permissive=0'
  probe='type=AVC msg=audit(12/08/26 10:00:02.000:3) : avc:  denied  { mac_admin } for  pid=2 comm=chcon capability=mac_admin  scontext=system_u:system_r:unconfined_service_t:s0 tcontext=system_u:system_r:unconfined_service_t:s0 tclass=capability2 permissive=0 
type=SELINUX_ERR msg=audit(12/08/26 10:00:02.000:4) : op=setxattr invalid_context=system_u:object_r:invalid_bootcinstall_testlabel_t:s0 '

  It 'passes when nothing was denied since setup'
    found 1 '<no matches>'
    When call check
    The status should be success
    The contents of file "$box/args" should equal '-i -m AVC,USER_AVC,SELINUX_ERR,USER_SELINUX_ERR -ts 12/08/26 10:00:00'
  End
  It "passes on a domain transition's usual denials"
    found 0 "----
$transition"
    When call check
    The status should be success
    The stderr should include 'noatsecure'
  End
  It 'fails on any other denial'
    found 0 "----
$transition
type=USER_AVC msg=audit(12/08/26 10:00:02.000:2) : pid=1 uid=dbus msg='avc:  denied  { send_msg } for msgtype=method_return scontext=system_u:system_r:system_dbusd_t:s0 tcontext=system_u:system_r:unconfined_service_t:s0 tclass=dbus permissive=0'"
    When call check
    The status should be failure
    The stderr should include 'send_msg'
  End
  It 'fails on a refused domain transition, which stops a service from starting (#620)'
    found 0 "$transition
type=AVC msg=audit(12/08/26 10:00:02.000:4) : avc:  denied  { nnp_transition } for  pid=6 comm=(openvpn) scontext=system_u:system_r:init_t:s0 tcontext=system_u:system_r:openvpn_t:s0 tclass=process2 permissive=0"
    When call check
    The status should be failure
    The stderr should include 'nnp_transition'
  End
  It 'fails on a denial beside the usual ones'
    found 0 "${transition%%rlimitinh*}send_msg }"
    When call check
    The status should be failure
    The stderr should include 'send_msg'
  End
  It "passes on bootc's probe of SELinux labels, which any update check makes"
    found 0 "$probe"
    When call check
    The status should be success
    The stderr should include 'mac_admin'
  End
  It "fails on a denial beside bootc's probe"
    found 0 "$probe
type=AVC msg=audit(12/08/26 10:00:02.000:5) : avc:  denied  { mac_admin } for  pid=2 comm=kea-dhcp4 capability=mac_admin scontext=system_u:system_r:dhcpd_t:s0 tcontext=system_u:system_r:dhcpd_t:s0 tclass=capability2 permissive=0"
    When call check
    The status should be failure
    The stderr should include 'kea-dhcp4'
  End
  It "passes on the denial of Fedora CoreOS's generator for /boot, when it is the first to make a directory"
    found 0 'type=AVC msg=audit(12/29/26 13:59:23.311:226) : avc:  denied  { create } for  pid=1736 comm=mkdir name=local-fs.target.wants scontext=system_u:system_r:coreos_boot_mount_generator_t:s0 tcontext=system_u:object_r:systemd_generator_unit_file_t:s0 tclass=dir permissive=1 '
    When call check
    The status should be success
    The stderr should include 'local-fs.target.wants'
  End
  It "passes on the denials of systemd's generators"
    found 0 'type=AVC msg=audit(12/08/26 10:00:02.000:6) : avc:  denied  { execute } for  pid=3 comm=coreos-sshd-gen name=sshd scontext=system_u:system_r:systemd_generic_generator_t:s0 tcontext=system_u:object_r:sshd_exec_t:s0 tclass=file permissive=1 
type=AVC msg=audit(12/08/26 10:00:02.000:7) : avc:  denied  { dac_override } for  pid=4 comm=systemd-getty-g capability=dac_override  scontext=system_u:system_r:systemd_getty_generator_t:s0 tcontext=system_u:system_r:systemd_getty_generator_t:s0 tclass=capability permissive=0 '
    When call check
    The status should be success
    The stderr should include 'coreos-sshd-gen'
  End
  It "fails on a denial of a systemd service, and of access to a generator"
    found 0 "$probe
type=AVC msg=audit(12/08/26 10:00:02.000:8) : avc:  denied  { read } for  pid=5 comm=systemd-network scontext=system_u:system_r:systemd_networkd_t:s0 tcontext=system_u:system_r:systemd_getty_generator_t:s0 tclass=file permissive=0"
    When call check
    The status should be failure
    The stderr should include "denials that count:
type=AVC msg=audit(12/08/26 10:00:02.000:8)"
  End
  It 'fails on another label the policy does not know'
    found 0 'type=SELINUX_ERR msg=audit(12/08/26 10:00:02.000:9) : op=setxattr invalid_context=system_u:object_r:andaru_unknown_t:s0 '
    When call check
    The status should be failure
    The stderr should include 'andaru_unknown_t'
  End
  It 'fails on a policy error'
    found 0 'type=SELINUX_ERR msg=audit(12/08/26 10:00:02.000:3) : op=security_compute_sid invalid_context=system_u:system_r:unconfined_service_t:s0'
    When call check
    The status should be failure
    The stderr should include 'invalid_context'
  End
  It 'fails when ausearch cannot read the log'
    found 1 'Error opening /var/log/audit/audit.log'
    When call check
    The status should be failure
    The stderr should include 'ausearch failed'
  End
End
