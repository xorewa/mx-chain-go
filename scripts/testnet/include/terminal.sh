# Determine which terminal emulator is available 
# (currently, one of "konsole", "gnome-terminal" or "none").
# TMUX support is in development.
TERMWRAPPER="none"

if [ -n "$(command -v "konsole")" ]
then
  export TERMWRAPPER="konsole"
elif [ -n "$(command -v "gnome-terminal")" ]
then
  export TERMWRAPPER="gnome-terminal"
fi

export CURRENT_TMUX_SESSION=""
export CURRENT_TMUX_LAYOUT="tiled"
declare -A TMUX_SESSION_PANES
declare -A TMUX_SESSION_FIRST_PANE
declare -A TMUX_PANE_ROLES

nativeCheckLivePanes() {
  [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]] || return 0
  local pane role state dead status signal output
  for pane in "${!TMUX_PANE_ROLES[@]}"; do
    role=${TMUX_PANE_ROLES[$pane]}
    state=$(tmuxCommand display-message -p -t "$pane" '#{pane_dead}|#{pane_dead_status}|#{pane_dead_signal}') || {
      printf 'Native %s pane %s disappeared before health\n' "$role" "$pane" >&2
      return 1
    }
    IFS='|' read -r dead status signal <<< "$state"
    if [[ $dead == 1 ]]; then
      output=$(tmuxCommand capture-pane -p -S -500 -t "$pane") || output=""
      if [[ -z $status ]]; then
        status=$(sed -n 's/^NATIVE_ROLE_EXIT_STATUS=\([0-9][0-9]*\)$/\1/p' <<< "$output" | tail -n 1)
      fi
      [[ -n $status ]] || status="signal:${signal:-unknown}"
      printf 'Native %s exited with status %s; pane %s output follows:\n' "$role" "$status" "$pane" >&2
      printf '%s\n' "$output" >&2
      return 1
    fi
  done
}

nativeReleasePaneRetention() {
  [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]] || return 0
  local session
  for session in "${!TMUX_SESSION_PANES[@]}"; do
    tmuxCommand set-window-option -t "$session:0" remain-on-exit off || return
  done
}

nativeRuntimeLimit() {
  [[ ${LOCALNET_MAX_SECONDS:-} =~ ^[0-9]{1,5}$ && -x /usr/bin/timeout ]] || return 1
  local seconds=$((10#$LOCALNET_MAX_SECONDS))
  local limit=3600 profile_file scope_file actual
  case ${LOCALNET_RUNTIME_PROFILE:-legacy} in
    legacy|op01) ;;
    ordinary) limit=600 ;;
    soak|package-u)
      if [[ ${LOCALNET_RUNTIME_PROFILE:-} == package-u ]]; then
        limit=6000
        [[ "$seconds" -eq "$limit" ]] || return 1
      else
        limit=21279
      fi
      [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 && -n ${TESTNETDIR:-} &&
         ! -L "$TESTNETDIR" && ! -L "$TESTNETDIR/soak" ]] || return 1
      profile_file="$TESTNETDIR/soak/runtime-seconds"
      [[ ${LOCALNET_SOAK_PROFILE_FILE:-} == "$profile_file" &&
         -f "$profile_file" && ! -L "$profile_file" &&
         ${LOCALNET_SOAK_PROFILE_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || return 1
      actual=$(sha256sum -- "$profile_file") || return 1
      [[ ${actual%% *} == "$LOCALNET_SOAK_PROFILE_SHA256" ]] || return 1
      cmp -s -- "$profile_file" <(printf '%s\n' "$seconds") || return 1
      scope_file="$TESTNETDIR/soak/runtime-scope"
      [[ ${LOCALNET_RUNTIME_SCOPE_FILE:-} == "$scope_file" &&
         -f "$scope_file" && ! -L "$scope_file" &&
         ${LOCALNET_RUNTIME_SCOPE_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || return 1
      actual=$(sha256sum -- "$scope_file") || return 1
      [[ ${actual%% *} == "$LOCALNET_RUNTIME_SCOPE_SHA256" ]] || return 1
      cmp -s -- "$scope_file" <(printf '%s\n' "$LOCALNET_RUNTIME_PROFILE") || return 1
      ;;
    *) return 1 ;;
  esac
  [[ "$seconds" -ge 1 && "$seconds" -le "$limit" ]] || return 1
  printf '%ss\n' "$seconds"
}

tmuxCommand() {
  if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
    [[ -n ${TESTNETDIR:-} && -n ${TMUX_SOCKET:-} && ! -L "$TESTNETDIR" && ! -L "$TMUX_SOCKET" ]] || return 1
    local package_root socket_path
    package_root=$(realpath -e -- "$TESTNETDIR") || return
    socket_path=$(realpath -m -- "$TMUX_SOCKET") || return
    [[ "$package_root" != / && "$socket_path" == "$package_root/"* ]] || return 1
  fi
  if [[ -n ${TMUX_SOCKET:-} ]]; then
    command tmux -f /dev/null -S "$TMUX_SOCKET" "$@"
  else
    command tmux "$@"
  fi
}

setTerminalSession() {
  if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
    [[ ${USETMUX:-0} == 1 ]] || return 1
    nativeRuntimeLimit >/dev/null || return
  fi
  if [ $USETMUX -eq 1 ]
  then
    local session_name=$1
    if [ -z "$session_name" ]
    then
      session_name=$CURRENT_TMUX_SESSION
    fi
    if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
      case "$session_name" in
        multiversx-tools|multiversx-nodes) session_name="sp2-runtime" ;;
      esac
    fi

    if [ "$(tmuxSessionAlreadyExists "$session_name")" -eq 0 ]
    then
      CURRENT_TMUX_SESSION=$session_name
      local first_pane
      if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 && "$session_name" == sp2-termui ]]; then
        first_pane=$(tmuxCommand new-session -d -P -F '#{pane_id}' -s "$session_name" -x 160 -y 48) || return
      else
        first_pane=$(tmuxCommand new-session -d -P -F '#{pane_id}' -s "$session_name") || return
      fi
      [[ $first_pane =~ ^%[0-9]+$ ]] || return 1
      if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
        tmuxCommand set-window-option -t "$session_name:0" remain-on-exit on || return
      fi
      TMUX_SESSION_FIRST_PANE[$session_name]=$first_pane
      TMUX_SESSION_PANES[$session_name]=1
    else
      CURRENT_TMUX_SESSION=$session_name
      if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 && ! -v TMUX_SESSION_PANES[$session_name] ]]; then
        printf 'Native session %s exists without this launcher owning its panes\n' "$session_name" >&2
        return 1
      fi
    fi
  fi
}

setTerminalLayout() {
  CURRENT_TMUX_LAYOUT=$1
}

showTerminalSession() {
  local session_name=$1
  local keepopen=$2
  # Private localnet sessions stay on their own server and are attached manually.
  if [[ -n ${TMUX_SOCKET:-} ]]; then
    return 0
  fi
  if [ $USETMUX -eq 1 ]
  then
    if [ $TERMWRAPPER == "none" ]
    then
      echo "No terminal emulator found. The tmux session will continue to run in background, and can be attached to manually."
    else
      executeCommandInTerminalEmulator "tmux attach-session -t $session_name" $keepopen
    fi
  fi
}

setWorkdirForNextCommands() {
  CURRENT_COMMAND_WORKDIR=$1
}

runCommandInTerminal() {
  local command_to_run=$1
  local keepopen=$2
  local role=${3:-}
  local runtime_limit
  if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
    [[ ${USETMUX:-0} == 1 ]] || return 1
    runtime_limit=$(nativeRuntimeLimit) || return
  fi

  if [ $USETMUX -eq 1 ]
  then
    local pane_to_use=${TMUX_SESSION_PANES[$CURRENT_TMUX_SESSION]}
    local pane_id
    if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
      nativeCheckLivePanes || return
    fi
    if [ "$pane_to_use" -gt 1 ]
    then
      pane_id=$(tmuxCommand split-window -P -F '#{pane_id}' -t "$CURRENT_TMUX_SESSION:0") || return
      [[ $pane_id =~ ^%[0-9]+$ ]] || return 1
      tmuxCommand select-layout -t "$CURRENT_TMUX_SESSION:0" "$CURRENT_TMUX_LAYOUT" || return
      let TMUX_SESSION_PANES[$CURRENT_TMUX_SESSION]=${TMUX_SESSION_PANES[$CURRENT_TMUX_SESSION]}+1
    else
      pane_id=${TMUX_SESSION_FIRST_PANE[$CURRENT_TMUX_SESSION]}
    fi
    local directory_command
    printf -v directory_command 'cd -- %q' "$CURRENT_COMMAND_WORKDIR"
    if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
      if [[ $role == termui ]]; then
        # The selected visibility reader binds TermUI as timeout's direct
        # child. Preserve that process identity and use tmux signal/status.
        command_to_run="exec /usr/bin/timeout --signal=INT --kill-after=20s $runtime_limit $command_to_run"
      else
        local wrapped_command quoted_command
        printf -v wrapped_command '%s; _native_rc=$?; printf "NATIVE_ROLE_EXIT_STATUS=%%s\\n" "$_native_rc"; exit "$_native_rc"' "$command_to_run"
        printf -v quoted_command '%q' "$wrapped_command"
        command_to_run="exec /usr/bin/timeout --signal=INT --kill-after=20s $runtime_limit /bin/bash --noprofile --norc -c $quoted_command"
      fi
    fi
    tmuxCommand send-keys -t "$pane_id" "$directory_command" C-m || { nativeCheckLivePanes; return 1; }
    tmuxCommand send-keys -t "$pane_id" "$command_to_run" C-m || { nativeCheckLivePanes; return 1; }
    if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
      TMUX_PANE_ROLES[$pane_id]=${role:-$CURRENT_TMUX_SESSION-$pane_to_use}
      printf 'Native %s launched in pane %s\n' "${TMUX_PANE_ROLES[$pane_id]}" "$pane_id"
    fi

    if [ "$pane_to_use" -eq 1 ]
    then
      let TMUX_SESSION_PANES[$CURRENT_TMUX_SESSION]=${TMUX_SESSION_PANES[$CURRENT_TMUX_SESSION]}+1
    fi
  else
    executeCommandInTerminalEmulator "$command_to_run" $keepopen
  fi
}

executeCommandInTerminalEmulator() {
  local command_to_run=$1
  local keepopen=$2
  if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
    return 1
  fi

  cd "$CURRENT_COMMAND_WORKDIR" || return

  if [ $TERMWRAPPER == "konsole" ]
  then
    if [ -z "$keepopen" ]
    then
      konsole -e $command_to_run &
    else
      konsole --noclose -e $command_to_run &
    fi
  fi

  if [ $TERMWRAPPER == "gnome-terminal" ]
  then
    gnome-terminal -- $command_to_run &
  fi

  if [ $TERMWRAPPER == "none" ]
  then
    echo "No terminal emulator found, command could not be run."
  fi

}

stopProcessByPort() {
  sendSignalToProcessByPort $1 2
}

pauseProcessByPort() {
  sendSignalToProcessByPort $1 19
}

resumeProcessByPort() {
  sendSignalToProcessByPort $1 18
}

sendSignalToProcessByPort() {
  local port=$1
  local pid=$(lsof -t -i:$port)
  local signal=$2

  if [ -n "$pid" ]
  then
    echo "Sending signal $signal to process $pid..."
    kill -n $signal $pid
  fi
}

tmuxSessionAlreadyExists() {
  local session_name=$1

  tmuxCommand has-session -t "$session_name" 2>/dev/null

  if [ $? != 0 ]
  then
    echo 0
  else
    echo 1
  fi
}

stopNativeLocalnet() {
  [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 && ${USETMUX:-0} == 1 ]] || return 1
  local panes pane pid dead attempt alive index comm window status signal output
  local pids=() pane_ids=() ended=()
  while IFS= read -r window; do
    [[ -n $window ]] || continue
    tmuxCommand set-window-option -t "$window" remain-on-exit on || return
  done < <(tmuxCommand list-windows -a -F '#{session_name}:#{window_index}')
  panes=$(tmuxCommand list-panes -a -F '#{pane_id} #{pane_pid} #{pane_dead}') || return
  while read -r pane pid dead; do
    [[ -n "$pane" ]] || continue
    [[ "$pane" =~ ^%[0-9]+$ && "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 && "$dead" =~ ^[01]$ ]] || return 1
    if [[ $dead == 1 ]]; then continue; fi
    pids+=("$pid")
    pane_ids+=("$pane")
    ended+=(0)
    tmuxCommand send-keys -t "$pane" C-c || return
  done <<< "$panes"

  for ((attempt=0; attempt<300; attempt++)); do
    alive=0
    for index in "${!pids[@]}"; do
      pid=${pids[$index]}
      # tmux retains exited panes for their status. A retained pane can leave a
      # zombie PID visible to kill -0 until the private server reaps it.
      dead=$(tmuxCommand display-message -p -t "${pane_ids[$index]}" '#{pane_dead}' 2>/dev/null) || dead=1
      # A pane ended below no longer exists, so its status cannot prove the
      # exit; its process is alive until kill -0 fails.
      if { [[ "$dead" == 0 ]] || [[ "${ended[$index]}" -eq 1 ]]; } && kill -0 "$pid" 2>/dev/null; then
        alive=1
        # Every native pane command is exec'd through /usr/bin/timeout. A pane
        # whose process is not timeout never started its command: the
        # interrupt reached its shell before the shell read the queued
        # command, the input was discarded and the shell waits at its prompt.
        # Such a pane is ended on this private server; the loop still proves
        # that its process exited.
        if [[ "${ended[$index]}" -eq 0 ]]; then
          comm=$(cat "/proc/$pid/comm" 2>/dev/null) || comm=""
          if [[ -n "$comm" && "$comm" != timeout ]]; then
            ended[$index]=1
            tmuxCommand kill-pane -t "${pane_ids[$index]}" 2>/dev/null || true
          fi
        fi
      fi
    done
    if [[ "$alive" -eq 0 ]]; then
      if status=$(tmuxCommand list-panes -a -F '#{pane_id}|#{pane_dead}|#{pane_dead_status}|#{pane_dead_signal}' 2>/dev/null); then
        while IFS='|' read -r pane dead comm signal; do
          [[ -n $pane ]] || continue
          if [[ $dead == 1 && -z $comm ]]; then
            output=$(tmuxCommand capture-pane -p -S -500 -t "$pane") || output=""
            comm=$(sed -n 's/^NATIVE_ROLE_EXIT_STATUS=\([0-9][0-9]*\)$/\1/p' <<< "$output" | tail -n 1)
          fi
          [[ -n $comm ]] || comm="signal:${signal:-unknown}"
          printf 'Native pane %s exited=%s status=%s\n' "$pane" "$dead" "$comm"
        done <<< "$status"
      fi
      if tmuxCommand list-sessions >/dev/null 2>&1; then
        tmuxCommand kill-server || return
      fi
      nativeRemovePrivateTmuxSocket || return
      return 0
    fi
    sleep 0.1
  done
  echo "Package-owned terminal processes did not exit after interrupt" >&2
  return 1
}

nativeRemovePrivateTmuxSocket() {
  [[ -n ${TMUX_SOCKET:-} ]] || return 0
  [[ -n ${TESTNETDIR:-} && ! -L "$TESTNETDIR" && ! -L "$TMUX_SOCKET" ]] || return 1
  local package_root socket_path
  package_root=$(realpath -e -- "$TESTNETDIR") || return
  socket_path=$(realpath -m -- "$TMUX_SOCKET") || return
  [[ "$package_root" != / && "$socket_path" == "$package_root/"* ]] || return 1
  [[ -e "$TMUX_SOCKET" ]] || return 0
  [[ -S "$TMUX_SOCKET" ]] || return 1
  tmuxCommand list-sessions >/dev/null 2>&1 && return 1
  rm -- "$TMUX_SOCKET"
}
