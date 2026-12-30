Pictures of the pull request, and the script of its walk.

The box, `lib.mjs` and `proxy.mjs` are those of https://github.com/andaru-project/andaru/tree/4440e5db602c7df16b0955327c46a628d59498b8: do its steps 1 to 5 first, as `w810.mjs` makes the list and the feeds that this walk uses. Put `w811.mjs` beside them, then:

    BOX_PASSWORD=<file> CHROMIUM=<path> PLAYWRIGHT=<path of playwright-core> node w811.mjs <folder for pictures>

It adds three feeds in the box's saved settings and deletes one of them.
