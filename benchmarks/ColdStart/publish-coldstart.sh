#!/bin/bash
# Publishes the cold-start probe and the empty app as JIT (framework-dependent), ReadyToRun and Native
# AOT builds into $1 (default: benchmarks/ColdStart/out):
#   <out>/{app,empty}-{jit,r2r,aot}/ColdStart.{App,Empty}
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/out}"
for name in App Empty; do
  lower=$(echo "$name" | tr '[:upper:]' '[:lower:]')
  proj="$here/ColdStart.$name/ColdStart.$name.csproj"
  dotnet publish "$proj" -c Release -o "$out/$lower-jit" -p:PublishReadyToRun=false -nologo -v q
  dotnet publish "$proj" -c Release -o "$out/$lower-r2r" -p:PublishReadyToRun=true -nologo -v q
  dotnet publish "$proj" -c Release -o "$out/$lower-aot" -p:PublishAot=true -p:SelfContained=true -nologo -v q
done
ls -l "$out"/*-aot/ColdStart.*
