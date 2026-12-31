Pictures of the pull request, and the script of its walk.

The box, `lib.mjs` and `proxy.mjs` are those of https://github.com/andaru-project/andaru/tree/4440e5db602c7df16b0955327c46a628d59498b8: do its steps 1 to 5 first. The box needs one saved IPv4 feed. Put `wnolist.mjs` beside them, then:

    BOX_PASSWORD=<file> CHROMIUM=<path> PLAYWRIGHT=<path of playwright-core> node wnolist.mjs <folder for pictures> after

It changes nothing in the box: the two known feeds are put into the page's answer.
