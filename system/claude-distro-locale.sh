# WSL login shells may inherit the locale of the launching Windows terminal.
if [ -r /etc/default/locale ]; then
  . /etc/default/locale
  export LANG
  if [ -n "${LANGUAGE:-}" ]; then export LANGUAGE; fi
fi
