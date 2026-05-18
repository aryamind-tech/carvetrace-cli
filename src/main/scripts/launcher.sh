#!/bin/sh
# CARVETRACE.OTS.COMPLETE_ROUNDTRIP B1 — launcher stub prepended to the fat jar.
# When ${DIR}/lib/ exists (un-shaded LGPL components like java-opentimestamps),
# its jars are added to the classpath alongside the launcher itself. The JVM
# reads the jar central directory from the trailing zip and ignores this stub.
DIR=$(cd "$(dirname "$0")" && pwd)
if [ -d "${DIR}/lib" ]; then
    exec java ${CARVETRACE_JAVA_OPTS:-} -cp "$0:${DIR}/lib/*" com.carvetrace.cli.CarveTraceCli "$@"
fi
exec java ${CARVETRACE_JAVA_OPTS:-} -jar "$0" "$@"
