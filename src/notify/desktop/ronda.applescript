-- Shows the text in `message` next to this app. Clicking a notification starts the
-- app again: there is no message then, so it opens the file named in `report`.

on folderPath()
	return do shell script "dirname " & quoted form of (POSIX path of (path to me))
end folderPath

on act()
	set base to folderPath()
	try
		set body to read (POSIX file (base & "/message")) as «class utf8»
	on error
		do shell script "f=$(cat " & quoted form of (base & "/report") & "); open \"$f\" || open -t \"$f\""
		return
	end try
	display notification body with title "Ronda"
	do shell script "rm -f " & quoted form of (base & "/message")
	delay 1
end act

on run
	act()
end run

on reopen
	act()
end reopen
