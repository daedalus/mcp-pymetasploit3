"""Pytest configuration for MCP pymetasploit3 tests."""

import pytest


@pytest.fixture(autouse=True)
def reset_client() -> None:
    """Reset the global client between tests."""
    import mcp_pymetasploit3.mcp as mcp_module

    mcp_module._client = None
    yield
    mcp_module._client = None
