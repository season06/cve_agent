"""The quick scenarios on every test run. The full check is `python -m verify`."""

import pytest

from verify.model import explore_state, initial_state, load_program


@pytest.mark.parametrize("scenario", ["packages", "images", "commands", "rebuilds"])
def test_rules_hold_in_every_reachable_state(scenario):
    program = load_program()
    seen = {initial_state(program, scenario)}
    queue = list(seen)
    while queue:
        _, reached, violation = explore_state(program, scenario, queue.pop())
        assert violation is None, violation
        queue += reached - seen
        seen |= reached
    assert len(seen) > 30
