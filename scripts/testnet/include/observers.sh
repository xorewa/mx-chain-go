source "$MULTIVERSXTESTNETSCRIPTSDIR/include/terminal.sh"

startObservers() {
  setTerminalSession "multiversx-nodes" || return
  setTerminalLayout "tiled"
  setWorkdirForNextCommands "$TESTNETDIR/node"
  iterateOverObservers startSingleObserver
}

pauseObservers() {
  iterateOverObservers pauseSingleObserver
}

resumeObservers() {
  iterateOverObservers resumeSingleObserver
}

stopObservers() {
  iterateOverObservers stopSingleObserver
}

iterateOverObservers() {
  local callback=$1
  local OBSERVER_INDEX=0

  # Iterate over Shard Observers
  (( max_shard_id=$SHARDCOUNT - 1 ))
  for SHARD in $(seq 0 1 $max_shard_id); do
    for _ in $(seq $SHARD_OBSERVERCOUNT); do
      if [ $OBSERVER_INDEX -ne $SKIP_OBSERVER_IDX ]; then
        $callback $SHARD $OBSERVER_INDEX || return
        sleep 0.2
      fi
      (( OBSERVER_INDEX++ ))
    done
  done

  # Iterate over Metachain Observers
  local SHARD="metachain"
  for META_OBSERVER in $(seq $META_OBSERVERCOUNT); do
    if [ $OBSERVER_INDEX -ne $SKIP_OBSERVER_IDX ]; then
      $callback $SHARD $OBSERVER_INDEX || return
      sleep 0.2
    fi
    (( OBSERVER_INDEX++ ))
  done
}

startSingleObserver() {
  local SHARD=$1
  local OBSERVER_INDEX=$2
  local startCommand
  startCommand="$(assembleCommand_startObserverNode $SHARD $OBSERVER_INDEX)" || return
  runCommandInTerminal "$startCommand" "" "observer$OBSERVER_INDEX"
}

pauseSingleObserver() {
  local SHARD=$1
  local OBSERVER_INDEX=$2
  let "PORT = $PORT_ORIGIN_OBSERVER + $OBSERVER_INDEX"
  pauseProcessByPort $PORT
}

resumeSingleObserver() {
  local SHARD=$1
  local OBSERVER_INDEX=$2
  let "PORT = $PORT_ORIGIN_OBSERVER + $OBSERVER_INDEX"
  resumeProcessByPort $PORT
}

stopSingleObserver() {
  local SHARD=$1
  local OBSERVER_INDEX=$2
  let "PORT = $PORT_ORIGIN_OBSERVER + $OBSERVER_INDEX"
  stopProcessByPort $PORT
}

assembleCommand_startObserverNode() {
  SHARD=$1
  OBSERVER_INDEX=$2
  let "PORT = $PORT_ORIGIN_OBSERVER + $OBSERVER_INDEX"
  let "RESTAPIPORT=$PORT_ORIGIN_OBSERVER_REST + $OBSERVER_INDEX"
  let "KEY_INDEX=$TOTAL_NODECOUNT - $OBSERVER_INDEX - 1"
  WORKING_DIR=$TESTNETDIR/node_working_dirs/observer$OBSERVER_INDEX

  KEYS_FLAGS="-validator-key-pem-file ./config/validatorKey.pem -sk-index $KEY_INDEX"
  # if node is running in multi key mode, in order to avoid loading the common allValidatorKeys.pem file
  # and force generating a new key for observers, simply provide an invalid path
  if [[ $MULTI_KEY_NODES -eq 1 ]]; then
        TMP_MISSING_PEM="missing-file.pem"
        KEYS_FLAGS="-all-validator-keys-pem-file $TMP_MISSING_PEM -validator-key-pem-file $TMP_MISSING_PEM"
  fi

  local quoted_working_dir rest_host="localhost"
  printf -v quoted_working_dir '%q' "$WORKING_DIR"
  if [[ ${NATIVE_CONFIG_PREFLIGHT:-0} -eq 1 ]]; then
    rest_host="127.0.0.1"
  fi
  local drwaConfigArgs="-config ./config/config_observer.toml"
  if [[ -n ${NATIVE_DRWA_STARTUP_RECORD:-} || -n ${NATIVE_DRWA_OVERLAY:-} ]]; then
    drwaConfigArgs=$(assembleNativeDRWAStartupConfigArgs observer) || return
  fi
  local nodeCommand="./node \
        -port $PORT --profile-mode -log-save -log-level $LOGLEVEL --log-logger-name --log-correlation --use-health-service -rest-api-interface $rest_host:$RESTAPIPORT \
        -destination-shard-as-observer $SHARD \
        $KEYS_FLAGS \
        -working-directory $quoted_working_dir $drwaConfigArgs $EXTRA_OBSERVERS_FLAGS"

  if [ -n "$NODE_NICENESS" ]
  then
    nodeCommand="nice -n $NODE_NICENESS $nodeCommand"
  fi

  printf '%s\n' "$nodeCommand"
}
