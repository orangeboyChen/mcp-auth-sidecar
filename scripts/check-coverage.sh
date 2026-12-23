#!/usr/bin/env bash
set -euo pipefail

profile=${1:-coverage.out}
awk '
  NR > 1 {
    count[$1] = $(NF - 1)
    if ($NF > 0) hit[$1] = 1
  }
  END {
    for (block in count) {
      statements += count[block]
      if (hit[block]) covered += count[block]
    }
    if (!statements) {
      print "No coverage statements found." > "/dev/stderr"
      exit 1
    }
    printf "Statement coverage: %.2f%% (%d of %d); minimum: 90%%\n", 100 * covered / statements, covered, statements
    exit !(100 * covered >= 90 * statements)
  }
' "$profile"
