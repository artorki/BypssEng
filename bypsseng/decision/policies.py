from bypsseng.domain.models import DiagnosisResult
from bypsseng.engine.rule_engine import RuleEngine


def setup_decision_rules():
    engine = RuleEngine()
    for key in ("portal", "ip", "direct", "dns", "udp", "dpi", "speed"):

        def matches(states, name=key):
            return states.get("layers", {}).get(name, {}).get("severity") not in (
                None,
                "none",
            )

        def explain(states, name=key):
            record = states["layers"][name]
            return DiagnosisResult(
                **{
                    k: record[k]
                    for k in (
                        "condition",
                        "confidence",
                        "severity",
                        "evidence",
                        "control",
                        "samples",
                    )
                }
            )

        engine.add_rule(matches, explain)
    return engine
