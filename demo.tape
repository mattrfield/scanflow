Output docs/demo.gif

Set FontSize 14
Set Width 1200
Set Height 800
Set Theme "Catppuccin Mocha"
Set Framerate 24
Set PlaybackSpeed 1

Hide
Type "cd /Users/mattsatt/scanflow"
Enter
Sleep 300ms
Show

# Show --help first
Type "./scanflow --help"
Sleep 600ms
Enter
Sleep 4s

# Clear for the main scan
Type "clear"
Enter
Sleep 400ms

# Full demo scan — top 100 ports, version detection, verbose
Type "./scanflow 127.0.0.1 -F -sT -sV -v -T4"
Sleep 800ms
Enter
Sleep 12s
