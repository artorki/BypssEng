import logging
from typing import Any, Callable, Dict, List

from bypsseng.domain.models import DiagnosisResult

logger = logging.getLogger("NetAnalyzer")


class RuleEngine:
    def __init__(self):
        self.rules: List[tuple] = []

    def add_rule(self, condition: Callable[[Dict[str, Any]], bool], action: Callable):

        self.rules.append((condition, action))

    def evaluate(self, context: Dict[str, Any]) -> List[DiagnosisResult]:

        diagnoses = []
        for condition, action in self.rules:
            try:
                if condition(context):
                    diagnoses.append(action(context))
            except Exception as e:
                logger.error(f"Error evaluating rule: {e}", exc_info=True)

        if not diagnoses and not context.get("layers"):
            return [
                DiagnosisResult("insufficient_data", 0, ["no_observations"], "unknown")
            ]
        return diagnoses
