# The install gate's add-on: render writes the setting it is given into gate.txt, which the gate reads back from the
# preview, so a script that never ran cannot pass for one that ran.

def render(ctx):
    return {"files": {"gate.txt": ctx["settings"]["word"] + "\n"}, "errors": []}
