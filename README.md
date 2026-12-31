Pictures of the pull request, and the script of its walk.

The box, `lib.mjs` and `proxy.mjs` are those of https://github.com/andaru-project/andaru/tree/4440e5db602c7df16b0955327c46a628d59498b8: do its steps 1 to 5 first. Put `w917.mjs` beside them, then:

    BOX_PASSWORD=<file> CHROMIUM=<path> PLAYWRIGHT=<path of playwright-core> node w917.mjs <folder for pictures> after

It changes nothing in the box. The failed read is answered by the browser, not by the engine.
