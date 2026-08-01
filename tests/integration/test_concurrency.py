from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from rosetta.reflex import ReflexKernel


def test_kernel_concurrent_processing_is_consistent(envelope_factory):
    kernel = ReflexKernel()
    envelopes = [envelope_factory(content={"message": str(index)}) for index in range(100)]
    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(kernel.process, envelopes))
    pair_id = results[0].pair_id
    state = kernel.get_pair_state(pair_id)
    assert state["message_count"] == 100
