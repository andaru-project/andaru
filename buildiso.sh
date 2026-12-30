set -eu
W=/var/tmp/andaru-gui-vm; mkdir -p $W; export TMPDIR=$W
cd ~/git/andaru; git fetch -q origin main
rm -rf $W/iso; mkdir $W/iso; git archive origin/main image | tar -x -C $W/iso
command -v skopeo jq xorriso podman
R=ghcr.io/andaru-project/andaru-nightly
skopeo inspect --raw docker://$R:nightly > $W/index.json
D=$(jq -r '.manifests[]|select(.platform.architecture=="amd64")|.digest' $W/index.json | head -1)
I=sha256:$(sha256sum < $W/index.json | cut -d' ' -f1)
echo "D=$D I=$I"
cd $W/iso; sh image/iso/build.sh $R nightly $D x86_64 $D $I $W/andaru.iso
