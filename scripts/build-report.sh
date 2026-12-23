#!/bin/bash
# Turns docs/REPORT.md into docs/REPORT.pdf. With --refresh it first reads the chart numbers from the finished scans.
cd "$(dirname "$0")/.." && exec python3 scripts/build_report.py "$@"
