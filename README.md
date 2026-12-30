Pictures of the pull request, and the scripts of its walk.

1. `buildiso.sh` builds an installer image from the nightly (podman, skopeo, jq, xorriso). Change its paths first.
2. `python3 box.py install andaru.iso` installs it in a VM without a way out to the network (QEMU, /dev/kvm). `python3 box.py run fresh` boots it; the first boot takes about five minutes.
3. `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout key.pem -out cert.pem -days 30 -subj /CN=walk`
4. `node proxy.mjs <web/dist of the branch> 28444 28443` serves the branch's pages in front of the box's engine.
5. `BOX_PASSWORD=<box.py's file password> CHROMIUM=<path> PLAYWRIGHT=<path of playwright-core> node w810.mjs <folder for pictures>`
