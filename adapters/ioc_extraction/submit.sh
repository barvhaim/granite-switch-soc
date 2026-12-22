#!/usr/bin/env bash
# Pack the job's source into the values file and submit it to Vela.
#   VELA_NAMESPACE=<namespace> COS_CLAIM=<pvc> ./submit.sh            render and submit
#   VELA_NAMESPACE=<namespace> COS_CLAIM=<pvc> ./submit.sh --dry-run  render only, to /tmp/<job>.rendered.yaml
# COS_CLAIM is the COS volume claim, mounted at /cos. JOB_NAME picks the job (default
# barha-soar-ioc2, round 2; round 1 ran as barha-soar-ioc).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ns=${VELA_NAMESPACE:?set VELA_NAMESPACE to your Vela namespace}
claim=${COS_CLAIM:?set COS_CLAIM to the COS volume claim}
job=${JOB_NAME:-barha-soar-ioc2}
[[ "$job" == barha-soar-* ]] || { echo "job names start with barha-soar-" >&2; exit 1; }
src=$(tar -C "$here" -czf - generate.py families2.py handmade.py handmade2.py portal.jsonl score.py job.py | base64 | tr -d '\n')
values=$(mktemp)
sed -e "s|__JOB_SRC_B64__|$src|" -e "s|__NAMESPACE__|$ns|" -e "s|__COS_CLAIM__|$claim|" \
  -e "s|^jobName: &jobName .*|jobName: \&jobName $job|" "$here/vela-job.yaml" > "$values"
rendered=/tmp/$job.rendered.yaml
helm template -f "$values" --set-string "environmentVariables[0].value=$(date +%Y%m%d_%H%M%S)" \
  mlbatch/pytorchjob-generator > "$rendered"
rm -f "$values"
if [[ "${1:-}" == "--dry-run" ]]; then echo "rendered $rendered"; exit 0; fi
oc create -n "$ns" -f "$rendered"
