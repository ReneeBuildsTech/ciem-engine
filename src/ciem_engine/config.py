"""
config.py -- minimal shared config. Kept deliberately small in v0.1: no
live-AWS credentials or account IDs needed yet since ingestion runs
entirely against identity-fixtures' synthetic dataset. Grows real config
(target AWS account, Pushgateway URL, SageMaker Canvas endpoint) when
those pieces get built.
"""

import os

PROMETHEUS_PUSHGATEWAY_URL = os.environ.get("CIEM_PUSHGATEWAY_URL")
