#!/usr/bin/env python3
"""stamp.py: copy stdin to stdout, each line preceded by the unix time with milliseconds (used for the node logs)."""
import sys, time
for line in sys.stdin:
    sys.stdout.write(f"{time.time():.3f} {line}"); sys.stdout.flush()
