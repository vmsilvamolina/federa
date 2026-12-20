# Regenerate docs/img/demo.gif: make demo-gif (needs vhs).
Output docs/img/demo.gif

Set Shell bash
Set FontSize 14
Set Width 1400
Set Height 300
Set Padding 20
Set TypingSpeed 40ms
Set Theme "Catppuccin Mocha"

Hide
Type "export PATH=$PWD/bin:$PATH PS1='$ ' && clear"
Enter
Show

Type "# Who can become the GCP admin service account?"
Enter
Sleep 500ms
Type "federa who-can -principal gcp:analytics-admin testdata"
Enter
Sleep 5s

Type "clear"
Enter
Type "# And what can each federated principal do once they get there?"
Enter
Sleep 500ms
Type "federa impact testdata"
Enter
Sleep 6s
