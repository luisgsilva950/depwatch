# 🐚  Loading this completion plugin does not start a scan.
_depwatcher() {
  local -a commands
  commands=('news:Read daily security advisories' 'scan:🔎  Scan dependencies' 'ecosystems:📦  List supported ecosystems' 'schedule:⏱️  Manage recurring scans' 'menubar:🖥️  Open macOS menu bar controls' 'alerts:🚨  Review malware alerts')
  if (( CURRENT == 2 )); then
    _describe '🛠️  Command' commands
    _arguments '--version[📦  Show the installed version]' '--zsh-plugin[🐚  Print the Zsh completion plugin]' '--help[❓  Show help]'
  elif [[ $words[2] == scan ]]; then
    local context state line
    local -A opt_args
    shift words
    (( CURRENT-- ))
    _arguments '--tree[🌳  Show the dependency tree]' \
      '--format[📄  Report format]:📄  Format:(text json)' \
      '*--type[🔎  Filter finding type]:🔎  Type:(malware vulnerability)' \
      '*--severity[🎚️  Filter exact severity]:🎚️  Severity:(none low medium high critical unknown)' \
      '--help[❓  Show help]' '1:📁  File or directory:_files'
  elif [[ $words[2] == menubar ]]; then
    _arguments '--background[Start the menu and return to the terminal]' '--help[Show help]'
  elif [[ $words[2] == schedule && CURRENT == 3 ]]; then
    local -a actions
    actions=('set:⚙️  Set target and interval' 'enable:▶️  Enable schedule' 'disable:⏸️  Disable schedule' 'status:📋  Show status' 'run:🔎  Run now')
    _describe '⏱️  Action' actions
  elif [[ $words[2] == schedule && $words[3] == set ]]; then
    _arguments '--every[⏱️  Scan interval]:interval:(15m 30m 1h 6h 1d)' '*:📁  Path:_files'
  elif [[ $words[2] == schedule && $words[3] == status ]]; then
    _arguments '--format[📄  Status format]:format:(text json)'
  elif [[ $words[2] == alerts ]]; then
    _arguments '--quiet[🔕  Silent if no pending alerts]' '--ack[✅  Acknowledge displayed alerts]'
  else
    _arguments '--help[❓  Show help]'
  fi
}
if (( $+functions[compdef] )); then
  compdef _depwatcher depwatcher
fi
if [[ -o interactive ]] && (( $+commands[depwatcher] )); then
  command depwatcher alerts --quiet >&2
fi
