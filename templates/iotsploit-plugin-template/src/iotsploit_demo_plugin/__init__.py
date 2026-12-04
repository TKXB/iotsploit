"""Local demo for the IoTSploit terminal interaction port."""

from iotsploit_core.core.exploit_spec import ExploitResult
from iotsploit_core.ports.interaction import PromptSugar


def run_demo(ask: PromptSugar) -> ExploitResult:
    scenario = ask.choose("Which sample scenario should the demo use?", ["walkthrough", "practice"])
    count = ask.integer("How many sample records should it summarize?", min_value=1, max_value=10, default=3)
    confirmed = ask.confirm(f"Summarize {count} sample records for the {scenario} scenario?")
    answers = {"scenario": scenario, "record_count": count, "confirmed": confirmed}
    if confirmed:
        message = f"Sample summary for {scenario}: {count} records."
    else:
        message = "You declined the sample summary."
    return ExploitResult(True, message, answers)


def main() -> None:
    print("Hello from the IoTSploit demo plugin!")
