#!/usr/bin/env bash
set -euo pipefail

go tool cover -func=coverage.out |
    awk -v minimum=94 '
        /^total:/ { coverage = $NF }
        END {
            if (coverage !~ /^[0-9]+(\.[0-9]+)?%$/) {
                print "Missing or invalid coverage total."
                exit 1
            }
            printf "Statement coverage is %s (minimum %d%%).\n", coverage, minimum
            exit (coverage + 0 < minimum)
        }
    ' | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
