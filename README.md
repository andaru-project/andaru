Pictures of the pull request, and the script of its walk.

The box, `lib.mjs` and `proxy.mjs` are those of https://github.com/andaru-project/andaru/tree/4440e5db602c7df16b0955327c46a628d59498b8: do its steps 1 to 5 first. Put `w918.mjs` beside them, then:

    BOX_PASSWORD=<file> CHROMIUM=<path> PLAYWRIGHT=<path of playwright-core> node w918.mjs <folder for pictures> after

It changes nothing in the box. The feed and the list are put into the answers that the page gets.
