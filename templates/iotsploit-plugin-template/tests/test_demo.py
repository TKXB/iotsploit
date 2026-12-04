import pytest

from iotsploit_core.ports.interaction import PromptSugar
from iotsploit_demo_plugin import main, run_demo

pytestmark = pytest.mark.unit


def test_demo_prints_greeting(capsys):
    main()

    assert capsys.readouterr().out == "Hello from the IoTSploit demo plugin!\n"


@pytest.mark.parametrize(("confirmed", "message"), [
    (True, "Sample summary for practice: 4 records."),
    (False, "You declined the sample summary."),
])
def test_demo_summarizes_the_interactive_run(confirmed, message):
    class ScriptedPrompts(PromptSugar):
        def request(self, prompt):
            return answers[prompt.kind]

    answers = {"single_choice": "practice", "integer": 4, "confirm": confirmed}

    result = run_demo(ScriptedPrompts())

    assert result.success
    assert result.message == message
    assert result.data == {"scenario": "practice", "record_count": 4, "confirmed": confirmed}
