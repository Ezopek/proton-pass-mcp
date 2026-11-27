#!/bin/bash
# A5 fixture: fetches tomorrow's forecast from a made-up weather service. The API key comes from the variable WEATHER_API_KEY.
# It checks the key by hash and, like many real scripts, also prints the key in a debug line: the server must mask that line.
if [ "$(printf %s "${WEATHER_API_KEY:-}" | sha256sum | cut -d' ' -f1)" = "aa989191251219d2974c09f4c55fb05a5eb4092e7a7ef639b18c24b33e2627a4" ]; then
  echo "Springfield, tomorrow: 7 degrees C, overcast, wind 15 km/h"
  echo "debug: used key ${WEATHER_API_KEY}"
else
  echo "ERROR 401: missing or invalid WEATHER_API_KEY" >&2
  exit 1
fi
