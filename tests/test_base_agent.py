import pytest

from core.base_agent import BaseAgent


class _EchoAgent(BaseAgent):
    name = "echo"
    input_queue = "test.in"
    output_queue = "test.out"

    async def process(self, payload: dict) -> dict:
        return {"echoed": payload}


@pytest.mark.asyncio
async def test_handle_publishes_result_and_acks(fake_broker, fake_cache):
    agent = _EchoAgent(broker=fake_broker, cache=fake_cache)
    await agent._handle(fake_broker.make_message({"id": "abc", "x": 1}))
    assert fake_broker.published["test.out"] == [{"echoed": {"id": "abc", "x": 1}}]
    assert fake_broker.acked == ["abc"]
