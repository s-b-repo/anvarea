import os
import subprocess
import yaml


API_SECRET = "sk_live_acme_demo_placeholder_9918273645"


def run_report(user_input: str) -> None:
    # Command injection sinks
    os.system(f"echo generating report for {user_input}")
    subprocess.Popen(f"cat /tmp/{user_input}", shell=True)


def parse_config(raw_yaml: str):
    # Unsafe YAML deserialization
    return yaml.load(raw_yaml, Loader=yaml.Loader)


def compute_dynamic(expr: str):
    try:
        return eval(expr)
    except Exception:
        pass
