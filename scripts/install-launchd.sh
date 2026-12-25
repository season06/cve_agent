#!/bin/bash
# Install or refresh the two launchd jobs. Safe to run again; also use it after changing .env or the code.
# Failed, late or stopped jobs have to be noticed by the monitoring of the host itself.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
agents="$HOME/Library/LaunchAgents"
logs="$HOME/Library/Logs/cve-agent"
domain="gui/$(id -u)"
mkdir -p "$logs"

install_job() { # label, module, log name, schedule keys
  local plist="$agents/$1.plist"
  cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$1</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>$root/scripts/run.sh</string><string>$2</string></array>
  $4
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>$logs/$3.log</string>
  <key>StandardErrorPath</key><string>$logs/$3.log</string>
</dict></plist>
PLIST
  plutil -lint -s "$plist"
  launchctl bootout "$domain/$1" 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do # bootout returns before the job is gone
    launchctl print "$domain/$1" >/dev/null 2>&1 || break
    sleep 1
  done
  launchctl bootstrap "$domain" "$plist"
  echo "loaded $1"
}

install_job com.user.cve-agent cve_agent main \
  '<key>StartCalendarInterval</key><dict><key>Hour</key><integer>8</integer><key>Minute</key><integer>30</integer></dict>'
install_job com.user.cve-agent-bot cve_agent.telegram.bot bot \
  '<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>60</integer>'
