#!/bin/bash
DIR="$(cd "$(dirname "$0")" && pwd)"
BOT_PID="/tmp/omni-bot.pid"
BOT_LOG="/tmp/omni-bot.log"
GUI_PID="/tmp/omni-gui.pid"
GUI_LOG="/tmp/omni-gui.log"

case "${1:-status}" in
  start)
    # Bot
    if [ -f "$BOT_PID" ] && kill -0 $(cat "$BOT_PID") 2>/dev/null; then
      echo "[OMNI] Bot running (PID: $(cat $BOT_PID))"
    else
      cd "$DIR" && source .env 2>/dev/null
      nohup node telegram-bot.js > "$BOT_LOG" 2>&1 & echo $! > "$BOT_PID"
      echo "[OMNI] Bot started (PID: $(cat $BOT_PID))"
    fi
    # GUI
    if [ -f "$GUI_PID" ] && kill -0 $(cat "$GUI_PID") 2>/dev/null; then
      echo "[OMNI-GUI] GUI running (PID: $(cat $GUI_PID))  http://localhost:3000"
    else
      pkill -9 -f "omni-gui.js" 2>/dev/null
      fuser -k 3000/tcp 2>/dev/null
      sleep 1
      cd "$DIR"
      nohup node omni-gui.js > "$GUI_LOG" 2>&1 & echo $! > "$GUI_PID"
      sleep 2
      echo "[OMNI-GUI] RUNNING (PID: $(cat $GUI_PID))  http://localhost:3000"
    fi
    sleep 1
    tail -n 5 "$BOT_LOG" 2>/dev/null
    ;;
  stop)
    [ -f "$BOT_PID" ] && { kill $(cat "$BOT_PID") 2>/dev/null; sleep 1; kill -9 $(cat "$BOT_PID") 2>/dev/null; rm -f "$BOT_PID"; echo "[OMNI] Bot stopped"; }
    [ -f "$GUI_PID" ] && { kill -9 $(cat "$GUI_PID") 2>/dev/null; rm -f "$GUI_PID"; }
    pkill -9 -f "omni-gui.js" 2>/dev/null
    fuser -k 3000/tcp 2>/dev/null
    echo "[OMNI-GUI] GUI stopped"
    ;;
  status)
    [ -f "$BOT_PID" ] && kill -0 $(cat "$BOT_PID") 2>/dev/null && echo "[OMNI] Bot RUNNING (PID: $(cat $BOT_PID))" || echo "[OMNI] Bot STOPPED"
    [ -f "$GUI_PID" ] && kill -0 $(cat "$GUI_PID") 2>/dev/null && echo "[OMNI-GUI] GUI RUNNING (PID: $(cat $GUI_PID))  http://localhost:3000" || echo "[OMNI-GUI] GUI STOPPED"
    echo "[OMNI-V6] Brain: $(node -e "try{require('./modules/phantom-brain-v6');process.stdout.write('READY')}catch(e){process.stdout.write(e.message)}" 2>/dev/null) | Stealth: $(node -e "try{require('./modules/stealth-engine-pro');process.stdout.write('READY')}catch(e){process.stdout.write(e.message)}" 2>/dev/null)"
    echo "[OMNI-V6] Intel: $(node -e "try{require('./modules/intel-amplifier');process.stdout.write('READY')}catch(e){process.stdout.write(e.message)}" 2>/dev/null) | Chains: $(node -e "try{require('./modules/chain-builder');process.stdout.write('READY')}catch(e){process.stdout.write(e.message)}" 2>/dev/null)"
    echo "[OMNI-V6] Orchestrator: $(node -e "try{require('./modules/orchestrator-v6');process.stdout.write('READY')}catch(e){process.stdout.write(e.message)}" 2>/dev/null)"
    ;;
  logs) [ -f "$BOT_LOG" ] && tail -f "$BOT_LOG" || echo "No logs" ;;
  gui-logs) cat "$GUI_LOG" 2>/dev/null || echo "No logs" ;;
  *) echo "Usage: ./control.sh [start|stop|status|logs|gui-logs]" ;;
esac
