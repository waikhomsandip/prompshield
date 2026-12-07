#!/usr/bin/env bash
set -euo pipefail

# Start zero-dependency Java 11 PromptShield gateway bound to 0.0.0.0:$PORT
exec java -cp /app/out com.promptshield.cli.PromptShieldCli serve
