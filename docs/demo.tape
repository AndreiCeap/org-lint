# Records docs/terminal.mp4 from one live run: vhs docs/demo.tape
# Read-only: about 8 GET calls per lint run. Needs a filled-in .env (human key).
Output docs/terminal.mp4
Set Shell bash
Set Width 1280
Set Height 720
Set FontSize 20
Set Theme "TokyoNight"
Set WindowBar ColorfulRight
Set Padding 20
Set TypingSpeed 25ms

Hide
Type "export PS1='[andrei]> ' && clear" Enter
Show

Type "# THREAT: steal ANY agent key, get whatever its policies allow." Enter
Sleep 1s
Type "# DEFENSE: org-lint reads 1Claw policies and agents, never a secret value." Enter
Sleep 1s
Type "npm run -s lint" Enter
Wait@60s
Sleep 4s

Type "clear" Enter
Type "# RESULT: expired policy rows still sit in the vault. Clean them up." Enter
Type "npm run -s lint -- --json | head -9" Enter
Wait@60s
Sleep 4s

Type "# CI gate: exit 1 only on a critical finding." Enter
Type "npm run -s lint -- --ci | tail -1; echo exit=${PIPESTATUS[0]}" Enter
Wait@60s
Sleep 4s
