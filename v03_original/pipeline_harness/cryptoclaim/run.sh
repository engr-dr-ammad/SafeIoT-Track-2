#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
python run.py
python run_presence.py
python deployment.py
python stress.py
python -m unittest -v test_verify test_claim_report
