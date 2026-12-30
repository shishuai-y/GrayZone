"""Explicit comparison of historical exact matching and documented prefix matching."""
import json
from functools import lru_cache

from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]


def load_rules():
    return json.loads((ROOT / "configs/sensitive_apis.json").read_text(encoding="utf-8"))["rules"]


class Matcher:
    def __init__(self, rules=None):
        self.rules = rules if rules is not None else load_rules()

    @lru_cache(maxsize=100000)
    def match(self, class_name, method_name, mode="prefix"):
        # Android nested classes use '$' in DEX while the source rules use '.'.
        normalized = class_name.replace("$", ".")
        result = set()
        for rule in self.rules:
            if mode == "legacy_exact":
                class_hit = class_name == rule["class"]
            elif mode == "prefix":
                class_hit = normalized.startswith(rule["class"])
            else:
                raise ValueError(mode)
            if class_hit and method_name.startswith(rule["method_prefix"]):
                result.add(rule["category"])
        if len(result) > 1:
            raise ValueError(f"Ambiguous category assignment: {class_name}.{method_name}: {result}")
        return next(iter(result), None)
