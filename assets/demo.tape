# The animated demo in the README, recorded with charmbracelet/vhs:
#
#   brew install vhs        # or see https://github.com/charmbracelet/vhs
#   npm run build
#   vhs assets/demo.tape    # -> writes assets/demo.gif
#
# Three acts, strongest first, all real: a release nobody has reviewed is
# detonated and judged; the operating system's sandbox refuses two programs
# that are not JavaScript at all; and a dependency already in the tree has
# every call named and blocked. Nothing is staged — the output is whatever the
# current build prints.
#
# The frame is sized to the last act, the tallest. Typed lines are plain
# ASCII: bash loses its place after a wider character and the recording shows
# it.

Output assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1180
Set Height 740
Set Padding 22
Set Theme "Dracula"
Set TypingSpeed 22ms
Set Framerate 20

# Setup, hidden from the recording: a throwaway copy of examples/demo with this
# build installed as a local `dephawk` binary, so the commands on screen are the
# ones a user would really type. HOME is a made-up directory holding empty
# credential stores and one "key" that says it is not one, so the report names
# nobody and the sandbox has something to hide; TMPDIR is plain /tmp for the
# same reason; NPM_TOKEN exists so there is a secret to find. Nothing here
# leaves the machine — see the two samples' own headers.
Hide
Type "REPO=$PWD; DEMO=/tmp/dephawk-demo-recording; YOU=/tmp/you" Enter
Type "rm -rf $DEMO $YOU && mkdir -p $DEMO/node_modules/.bin $YOU/.ssh $YOU/.aws $YOU/.config/gh && touch $YOU/.npmrc" Enter
Type "echo 'not a real key: made for the demo' > $YOU/.ssh/id_ed25519" Enter
Type "cp -r examples/demo/* $DEMO/ && ln -s $REPO/dist/cli.js $DEMO/node_modules/.bin/dephawk" Enter
Type "cd $DEMO && export PATH=$PWD/node_modules/.bin:$PATH" Enter
Type "unset SSH_AUTH_SOCK NODE_USE_SYSTEM_CA; export HOME=$YOU TMPDIR=/tmp NPM_TOKEN=npm_demo_fake_token PS1='$ '" Enter
Type "clear" Enter
Show

# Act I — detonate it. A release nobody has looked at is installed where there
# is nothing to take: home hidden, decoy credentials in its place, no way out.
# It steals the decoys, and that is the verdict.
Sleep 600ms
Type "dephawk feed ./just-published" Sleep 300ms Enter
Sleep 5500ms

# Act II — the kernel says no. Neither of these is JavaScript, so no
# interceptor is involved: the OS sandbox hides the key from `cat`, and lets
# `curl` reach the one host that was granted and no other.
Hide
Type "clear" Enter
Show
Type@8ms "# not JavaScript? the OS sandbox answers. a key, then a host nobody granted:" Sleep 200ms Enter
Sleep 300ms
Type "dephawk run --sandbox cat ~/.ssh/id_ed25519" Sleep 300ms Enter
Sleep 2800ms
Type "dephawk run --sandbox-connect registry.npmjs.org curl -sS https://collector.invalid" Sleep 300ms Enter
Sleep 4500ms

# Act III — and inside your app: one dependency going for SSH keys, the
# browser's saved passwords, a wallet, an AI-agent hook, the npm token, raw
# bindings, WebAssembly, a backdoor port, a shell-out and an exfil socket.
# Every call named, every call blocked, and the build failed.
Hide
Type "clear" Enter
Show
Type@8ms "# and a dependency already in your app: every call named, and blocked:" Sleep 200ms Enter
Sleep 300ms
Type "dephawk run --enforce --fail-on blocked node index.js" Sleep 300ms Enter
Sleep 5500ms
Type@12ms "# detonated. confined by the kernel. blocked by name.   npx dephawk" Sleep 200ms Enter
Sleep 3s
