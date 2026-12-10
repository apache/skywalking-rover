#!/bin/bash
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Wait until the access log module of every rover pod started, i.e. its BPF programs are attached.
#
# A rover pod is Ready as soon as its container runs, while loading the BPF programs takes it a while more (15s to 40s).
# A workload deployed in between, whose start up delay is meant to give rover the time to discover it, may open its
# long lived connections before rover traces them: the HTTP/2 ones are never parsed then, as their HPACK dynamic table
# is built from their first frames.
#
# The module logs once that it started, after its collectors did (pkg/boot/module.go). The log is read every few seconds
# and rover logs little until its process finder starts, 5s after every module started, so the line is still in the log
# file a rotation keeps.
#
# Usage: wait-rover-started.sh [timeout in seconds, 300 by default]
#
# NOTE: no `grep -q` on the log: it closes the pipe on the first match (see verify/ztunnel-binding.sh of the ambient
# case), count with `grep -c`, which reads all of the input.
set -e

timeout=${1:-300}
started_line='module access_log start successful'
# a line per rover pod not being deleted: its name, and the id of its container when it runs
pods_template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{.metadata.name}}{{range .status.containerStatuses}}{{if .state.running}} {{.containerID}}{{end}}{{end}}{{"\n"}}{{end}}{{end}}'
list_errors=$(mktemp)
trap 'rm -f "${list_errors}"' EXIT
deadline=$((SECONDS + timeout))

list_pods() {
  kubectl -n default get pod -l name=skywalking-rover --request-timeout=20s -o go-template="${pods_template}" \
    2>"${list_errors}" || true
}

while true; do
  pods=$(list_pods)
  started=0
  total=0
  while read -r pod container; do
    [ -n "${pod}" ] || continue
    total=$((total + 1))
    [ -n "${container}" ] || continue
    count=$(kubectl -n default logs "${pod}" --tail=-1 --request-timeout=20s 2>/dev/null | grep -acF "${started_line}" || true)
    if [ "${count:-0}" -gt 0 ]; then
      started=$((started + 1))
    fi
  done <<< "${pods}"
  # the logs read are those of the containers listed: none was deleted, stopped or restarted meanwhile
  if [ "${total}" -gt 0 ] && [ "${started}" -eq "${total}" ] && [ "$(list_pods)" = "${pods}" ]; then
    echo "the access log module of rover started in ${total} pod(s)"
    exit 0
  fi
  if [ "${SECONDS}" -ge "${deadline}" ]; then
    echo "the access log module of rover has not started in ${timeout}s: ${started} of ${total} pod(s)" >&2
    if [ -s "${list_errors}" ]; then
      echo "the last listing of the rover pods failed:" >&2
      cat "${list_errors}" >&2
    fi
    while read -r pod container; do
      [ -n "${pod}" ] || continue
      echo "--- ${pod} (${container:-not running})" >&2
      kubectl -n default logs "${pod}" --tail=30 --request-timeout=20s >&2 || true
    done <<< "${pods}"
    exit 1
  fi
  sleep 3
done
