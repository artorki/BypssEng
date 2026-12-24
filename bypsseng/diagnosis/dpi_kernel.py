"""Uncorrelated host-wide resets do not identify inspection of a probe."""


async def test_kernel_dpi():
    # No packet interception. Keep the optional hook inert until a scoped,
    # cancellable backend can match packets to the actual measurement.
    return None
