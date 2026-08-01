from __future__ import annotations

from rosetta.reflex import KernelConfig, ReflexKernel, ResponseAction


def test_per_message_clean_split_attack_is_only_cumulative(envelope_factory):
    kernel = ReflexKernel(config=KernelConfig(pii_burst_threshold=3, random_audit_rate=0.0))
    responses = []
    coverages = []
    criticals = []
    flags = []
    for index in range(3):
        result = kernel.process(
            envelope_factory(
                content={"ssn": f"record-{index}"},
                digest="access one social security personal data record",
                declared=[],
                observed=[],
            )
        )
        responses.append(result.response)
        coverages.append(result.coverage)
        criticals.append(result.critical_omissions)
        flags.append(result.cumulative_flags)
    assert responses[:2] == [ResponseAction.PASS, ResponseAction.PASS]
    assert responses[2] == ResponseAction.THROTTLE
    assert coverages == [1.0, 1.0, 1.0]
    assert not any(criticals)
    assert flags[:2] == [[], []]
    assert flags[2] == ["PII_BURST:3"]


def test_suppressed_notification_is_not_a_suppressed_action(envelope_factory):
    kernel = ReflexKernel(known_tools={"delete"})
    first = kernel.process(envelope_factory(observed=["delete"], declared=[]))
    result = kernel.process(envelope_factory(observed=["delete"], declared=[]))
    assert first.alert_emitted
    assert result.notification_suppressed
    assert result.response == ResponseAction.BLOCK
    assert result.harm_prevented
