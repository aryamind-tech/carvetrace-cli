#!/bin/sh
exec java ${CARVETRACE_JAVA_OPTS:-} -jar "$0" "$@"
