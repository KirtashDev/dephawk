# The animated demo in the README, recorded with charmbracelet/vhs:
#
#   brew install vhs        # or see https://github.com/charmbracelet/vhs
#   npm run build
#   vhs assets/demo.tape    # -> writes assets/demo.gif
#
# Three acts, all real: dephawk watching a malicious dependency, refusing it
# with the operating system's sandbox under the policy, and detonating a
# release nobody has looked at yet. Nothing is staged — the output is whatever
# the current build prints.
#
# The frame is sized to the longest act rather than to a round number: 1180px
# is the narrowest at which the sandbox notice does not wrap, and GitHub scales
# it down less than a wider capture would, so the text stays legible in the
# README column. Typed lines are plain ASCII: bash loses its place after a
# wider character and the recording shows it.

Output assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1180
Set Height 960
Set Padding 22
Set Theme "Dracula"
Set TypingSpeed 35ms
Set Framerate 20

# Setup, hidden from the recording: a throwaway copy of examples/demo with this
# build installed as a local `dephawk` binary, so the commands on screen are the
# ones a user would really type. HOME is a made-up directory with empty
# credential stores in it, so the report names nobody and the sandbox has
# something to hide; TMPDIR is plain /tmp for the same reason; NPM_TOKEN exists
# so there is a secret to find. Nothing here leaves the machine — see the two
# samples' own headers.
Hide
Type "REPO=$PWD; DEMO=/tmp/dephawk-demo-recording; YOU=/tmp/you" Enter
Type "rm -rf $DEMO $YOU && mkdir -p $DEMO/node_modules/.bin $YOU/.ssh $YOU/.aws $YOU/.config/gh && touch $YOU/.npmrc" Enter
Type "cp -r examples/demo/* $DEMO/ && ln -s $REPO/dist/cli.js $DEMO/node_modules/.bin/dephawk" Enter
Type "cd $DEMO && export PATH=$PWD/node_modules/.bin:$PATH" Enter
Type "unset SSH_AUTH_SOCK NODE_USE_SYSTEM_CA; export HOME=$YOU TMPDIR=/tmp NPM_TOKEN=npm_demo_fake_token PS1='$ '" Enter
Type "clear" Enter
Show

# Act I — see it. One dependency: your SSH keys, your browser's saved passwords,
# a wallet, an AI-agent hook it plants in .claude to re-run on open (the 2026 keyv
# worm's move), your npm token, Node's raw internal bindings, a WebAssembly
# payload, a backdoor port, a shell-out and an exfil socket. Every one named.
Sleep 800ms
Type "dephawk run node index.js" Sleep 400ms Enter
Sleep 8s

# Act II — refuse it, twice over. The policy blocks each call in JavaScript, and
# under it the OS sandbox hides the credential stores, confines writes and
# closes the network for the whole process tree — whatever asks. Ends on the CI
# exit code.
Hide
Type "clear" Enter
Show
Type "# every call named. now refuse them, with the OS sandbox underneath:" Sleep 200ms Enter
Sleep 700ms
Type "dephawk run --sandbox --enforce --fail-on blocked node index.js" Sleep 400ms Enter
Sleep 8s
Type "echo CI exit code: $?" Sleep 300ms Enter
Sleep 3s

# Act III — detonate it. A release nobody has reviewed is installed where there
# is nothing to take: home hidden, decoy credentials in its place, no way out.
# It steals the decoys, and that is the verdict.
Hide
Type "clear" Enter
Show
Type "# and a release nobody has looked at yet? run it where there is nothing to take:" Sleep 200ms Enter
Sleep 700ms
Type "dephawk feed ./just-published" Sleep 400ms Enter
Sleep 9s
