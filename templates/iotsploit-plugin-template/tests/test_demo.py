import pytest

from iotsploit_demo_plugin import main

pytestmark = pytest.mark.unit


def test_demo_prints_greeting(capsys):
    main()

    assert capsys.readouterr().out == "Hello from the IoTSploit demo plugin!\n"
