Pictures of the pull request, and the scripts that measured the rows.

The box, `lib.mjs` and `proxy.mjs` are those of https://github.com/andaru-project/andaru/tree/4440e5db602c7df16b0955327c46a628d59498b8: do its steps 1 to 5 first. `w810.mjs` makes the list and the feeds that these scripts look at. Put the scripts beside them, then:

    export BOX_PASSWORD=<file> CHROMIUM=<path> PLAYWRIGHT=<path of playwright-core>
    node w812.mjs <folder for pictures> after yes     # 390 px; WIDTH=320 for a narrower phone
    node aria812.mjs                                  # what a screen reader gets
    node order812.mjs                                 # the buttons of "Change order"; needs a folder shots
    node words812.mjs                                 # whether a button breaks inside a word, at 320, 360 and 390 px
    node long812.mjs                                  # a long name on a button, and two failed feeds, put into the page

`w812.mjs` prints the height of each row, the controls under 44 px, the ones that something covers, the labels that are cut and whether the page scrolls sideways. With `yes` it first saves a list with the longest name, which is off. It applies nothing. `words812.mjs` saves credentials and a script when there are none.
