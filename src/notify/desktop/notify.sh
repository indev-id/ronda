# $1 text, $2 report. Waits for the click; older versions cannot, so they only show it.
if notify-send --help 2>&1 | grep -q -e --action; then
  clicked=$(notify-send --app-name=Ronda --action=default=Open -- Ronda "$1") || exit 1
  if [ "$clicked" = default ]; then exec xdg-open "$2"; fi
else
  exec notify-send --app-name=Ronda -- Ronda "$1
$2"
fi
