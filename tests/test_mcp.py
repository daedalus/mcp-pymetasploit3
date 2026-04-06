"""Tests for MCP pymetasploit3 server."""

from unittest.mock import MagicMock, patch

import pytest


class TestConnect:
    """Tests for the connect tool."""

    def test_connect_success(self):
        """Test successful connection to RPC server."""
        from mcp_pymetasploit3.mcp import connect

        mock_client = MagicMock()
        mock_client.authenticated = True
        mock_client.host = "127.0.0.1"
        mock_client.port = 55553
        mock_client.ssl = False

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            result = connect("password", host="127.0.0.1", port=55553, ssl=False)

        assert result["status"] == "connected"
        assert result["authenticated"] is True
        assert result["host"] == "127.0.0.1"
        assert result["port"] == 55553

    def test_connect_auth_failure(self):
        """Test connection with authentication failure."""
        from pymetasploit3.msfrpc import MsfAuthError

        from mcp_pymetasploit3.mcp import connect

        with patch(
            "mcp_pymetasploit3.mcp.MsfRpcClient",
            side_effect=MsfAuthError("Auth failed"),
        ):
            with pytest.raises(RuntimeError, match="Authentication failed"):
                connect("wrongpassword")


class TestDisconnect:
    """Tests for the disconnect tool."""

    def test_disconnect_when_connected(self):
        """Test disconnecting when client is connected."""
        from mcp_pymetasploit3.mcp import connect, disconnect

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = disconnect()
        assert result["status"] == "disconnected"

    def test_disconnect_when_not_connected(self):
        """Test disconnecting when no client is connected."""
        from mcp_pymetasploit3.mcp import disconnect

        result = disconnect()
        assert result["status"] == "disconnected"


class TestGetClientInfo:
    """Tests for the get_client_info tool."""

    def test_get_info_when_connected(self):
        """Test getting client info when connected."""
        from mcp_pymetasploit3.mcp import connect, get_client_info

        mock_client = MagicMock()
        mock_client.authenticated = True
        mock_client.host = "192.168.1.100"
        mock_client.port = 55553
        mock_client.ssl = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password", host="192.168.1.100", ssl=True)

        result = get_client_info()
        assert result["connected"] is True
        assert result["authenticated"] is True
        assert result["host"] == "192.168.1.100"
        assert result["ssl"] is True

    def test_get_info_when_not_connected(self):
        """Test getting client info when not connected."""
        import sys

        # Remove the module to force re-import
        if "mcp_pymetasploit3.mcp" in sys.modules:
            del sys.modules["mcp_pymetasploit3.mcp"]
        if "mcp_pymetasploit3" in sys.modules:
            del sys.modules["mcp_pymetasploit3"]

        import mcp_pymetasploit3.mcp as mcp_module

        mcp_module._client = None
        from mcp_pymetasploit3.mcp import get_client_info

        result = get_client_info()
        assert result["connected"] is False
        assert result["authenticated"] is False


class TestListModules:
    """Tests for the list_modules tool."""

    def test_list_exploits(self):
        """Test listing exploit modules."""
        from mcp_pymetasploit3.mcp import connect, list_modules

        mock_client = MagicMock()
        mock_client.modules.exploits = ["exploit1", "exploit2"]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = list_modules("exploit")
        assert result == ["exploit1", "exploit2"]

    def test_list_payloads(self):
        """Test listing payload modules."""
        from mcp_pymetasploit3.mcp import connect, list_modules

        mock_client = MagicMock()
        mock_client.modules.payloads = ["payload1", "payload2"]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = list_modules("payload")
        assert result == ["payload1", "payload2"]

    def test_list_invalid_module_type(self):
        """Test listing with invalid module type."""
        from mcp_pymetasploit3.mcp import connect, list_modules

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        with pytest.raises(ValueError, match="Invalid module type"):
            list_modules("invalid")


class TestUseModule:
    """Tests for the use_module tool."""

    def test_use_module_success(self):
        """Test successfully loading a module."""
        from mcp_pymetasploit3.mcp import connect, use_module

        mock_module = MagicMock()
        mock_module.description = "Test exploit"
        mock_module.options = ["RHOSTS", "RPORT"]
        mock_module.required = ["RHOSTS"]

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = use_module("exploit", "test/exploit")
        assert result["status"] == "loaded"
        assert result["type"] == "exploit"
        assert result["name"] == "test/exploit"


class TestExecuteModule:
    """Tests for the execute_module tool."""

    def test_execute_without_payload(self):
        """Test executing a module without payload."""
        from mcp_pymetasploit3.mcp import connect, execute_module

        mock_module = MagicMock()
        mock_module.execute.return_value = {"job_id": 1, "uuid": "test-uuid"}

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = execute_module("exploit", "test/exploit")
        assert result["job_id"] == 1
        assert result["uuid"] == "test-uuid"

    def test_execute_with_payload(self):
        """Test executing a module with payload."""
        from mcp_pymetasploit3.mcp import connect, execute_module

        mock_module = MagicMock()
        mock_module.execute.return_value = {"job_id": 2, "uuid": "test-uuid-2"}

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = execute_module("exploit", "test/exploit", payload="cmd/unix/interact")
        assert result["job_id"] == 2


class TestListSessions:
    """Tests for the list_sessions tool."""

    def test_list_sessions(self):
        """Test listing active sessions."""
        from mcp_pymetasploit3.mcp import connect, list_sessions

        mock_client = MagicMock()
        mock_client.sessions.list = {"1": {"type": "shell", "host": "192.168.1.100"}}
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = list_sessions()
        assert "1" in result
        assert result["1"]["type"] == "shell"


class TestSessionInteraction:
    """Tests for session interaction tools."""

    def test_interact_session(self):
        """Test interacting with a session."""
        from mcp_pymetasploit3.mcp import connect, interact_session

        mock_session = MagicMock()
        mock_session.read.return_value = "root"

        mock_client = MagicMock()
        mock_client.sessions.session.return_value = mock_session
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = interact_session("1", "whoami")
        assert "output" in result

    def test_stop_session(self):
        """Test stopping a session."""
        from mcp_pymetasploit3.mcp import connect, stop_session

        mock_session = MagicMock()

        mock_client = MagicMock()
        mock_client.sessions.session.return_value = mock_session
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = stop_session("1")
        assert result["status"] == "stopped"
        mock_session.stop.assert_called_once()


class TestConsoleManagement:
    """Tests for console management tools."""

    def test_create_console(self):
        """Test creating a new console."""
        from mcp_pymetasploit3.mcp import connect, create_console

        mock_console = MagicMock()
        mock_console.cid = "1"
        mock_console.read.return_value = {"prompt": "msf6 > "}

        mock_client = MagicMock()
        mock_client.consoles.console.return_value = mock_console
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = create_console()
        assert result["cid"] == "1"

    def test_destroy_console(self):
        """Test destroying a console."""
        from mcp_pymetasploit3.mcp import connect, destroy_console

        mock_console = MagicMock()

        mock_client = MagicMock()
        mock_client.consoles.console.return_value = mock_console
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = destroy_console("1")
        assert result["status"] == "destroyed"
        mock_console.destroy.assert_called_once()


class TestJobs:
    """Tests for job management tools."""

    def test_list_jobs(self):
        """Test listing running jobs."""
        from mcp_pymetasploit3.mcp import connect, list_jobs

        mock_client = MagicMock()
        mock_client.jobs.list = {"0": {"name": "Exploit"}}
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = list_jobs()
        assert "0" in result

    def test_stop_job(self):
        """Test stopping a job."""
        from mcp_pymetasploit3.mcp import connect, stop_job

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = stop_job("0")
        assert result["status"] == "stopped"


class TestCore:
    """Tests for core functionality tools."""

    def test_get_framework_version(self):
        """Test getting framework version."""
        from mcp_pymetasploit3.mcp import connect, get_framework_version

        mock_client = MagicMock()
        mock_client.core.version = {"version": "6.4.0", "api": "1.0"}
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_framework_version()
        assert result["version"] == "6.4.0"

    def test_core_save(self):
        """Test saving core state."""
        from mcp_pymetasploit3.mcp import connect, core_save

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = core_save()
        assert result["status"] == "saved"


class TestDatabase:
    """Tests for database management tools."""

    def test_db_list_hosts(self):
        """Test listing hosts."""
        from mcp_pymetasploit3.mcp import connect, db_list_hosts

        mock_client = MagicMock()
        mock_client.db.workspace.hosts.list = [{"host": "192.168.1.100"}]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = db_list_hosts()
        assert len(result) == 1
        assert result[0]["host"] == "192.168.1.100"

    def test_db_list_services(self):
        """Test listing services."""
        from mcp_pymetasploit3.mcp import connect, db_list_services

        mock_client = MagicMock()
        mock_client.db.workspace.services.list = [{"port": 22, "name": "ssh"}]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = db_list_services()
        assert len(result) == 1
        assert result[0]["name"] == "ssh"


class TestSearchModules:
    """Tests for module search functionality."""

    def test_search_modules(self):
        """Test searching for modules."""
        from mcp_pymetasploit3.mcp import connect, search_modules

        mock_client = MagicMock()
        mock_client.modules.search.return_value = [
            {"type": "exploit", "name": "windows/smb/test"}
        ]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = search_modules("smb")
        assert len(result) == 1
        assert result[0]["type"] == "exploit"


class TestConnectionErrors:
    """Tests for connection error handling."""

    def test_operations_without_connection(self):
        """Test that operations fail without connection."""
        import sys

        # Remove the module to force re-import
        if "mcp_pymetasploit3.mcp" in sys.modules:
            del sys.modules["mcp_pymetasploit3.mcp"]
        if "mcp_pymetasploit3" in sys.modules:
            del sys.modules["mcp_pymetasploit3"]

        import mcp_pymetasploit3.mcp as mcp_module

        mcp_module._client = None
        from mcp_pymetasploit3.mcp import list_modules

        with pytest.raises(RuntimeError, match="Not connected"):
            list_modules("exploit")

    def test_get_session_info_nonexistent(self):
        """Test getting info for non-existent session."""
        from mcp_pymetasploit3.mcp import connect, get_session_info

        mock_client = MagicMock()
        mock_client.sessions.list = {}
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        with pytest.raises(ValueError, match="Session .* not found"):
            get_session_info("999")
