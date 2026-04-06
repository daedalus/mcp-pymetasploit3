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


class TestPayloadManagement:
    """Tests for payload management tools."""

    def test_generate_payload(self):
        """Test creating and generating a payload."""
        from mcp_pymetasploit3.mcp import connect, generate_payload

        mock_payload = MagicMock()
        mock_payload.payload_generate.return_value = b"shellcode"

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_payload
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = generate_payload(
            "linux/x86/shell_reverse_tcp", lhost="192.168.1.1", lport=4444
        )
        assert "payload" in result

    def test_generate_payload_string_output(self):
        """Test creating payload with string output."""
        from mcp_pymetasploit3.mcp import connect, generate_payload

        mock_payload = MagicMock()
        mock_payload.payload_generate.return_value = "shellcode_string"

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_payload
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = generate_payload("cmd/unix/reverse", lhost="192.168.1.1")
        assert result["payload"] == "shellcode_string"
        assert result["format"] == "raw"

    def test_get_payload_options(self):
        """Test getting payload options."""
        from mcp_pymetasploit3.mcp import connect, get_module_options

        mock_module = MagicMock()
        mock_module._moptions = {"LHOST": {"type": "address", "required": True}}

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_module_options("payload", "linux/x86/shell_reverse_tcp")
        assert "LHOST" in result

    def test_set_payload_option(self):
        """Test setting a payload option."""
        from mcp_pymetasploit3.mcp import connect, set_module_option

        mock_module = MagicMock()

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = set_module_option(
            "payload", "linux/x86/shell_reverse_tcp", "LPORT", 4444
        )
        assert result["status"] == "set"
        assert result["option"] == "LPORT"


class TestModuleTargets:
    """Tests for module target tools."""

    def test_get_module_targets(self):
        """Test getting module targets."""
        from mcp_pymetasploit3.mcp import connect, get_module_targets

        mock_module = MagicMock()
        mock_module.targets = {0: "Automatic", 1: "Windows XP SP3"}

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_module_targets("exploit", "windows/smb/ms17_010_psexec")
        assert 0 in result
        assert 1 in result

    def test_set_module_target(self):
        """Test setting module target."""
        from mcp_pymetasploit3.mcp import connect, set_module_target

        mock_module = MagicMock()

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = set_module_target("exploit", "windows/smb/ms17_010_psexec", 1)
        assert result["status"] == "set"
        assert result["target"] == 1

    def test_get_target_payloads(self):
        """Test getting compatible payloads for a target."""
        from mcp_pymetasploit3.mcp import connect, get_target_payloads

        mock_module = MagicMock()
        mock_module.targetpayloads.return_value = ["cmd/unix/interact"]

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_target_payloads("exploit", "unix/ftp/vsftpd_234_backdoor", 0)
        assert "cmd/unix/interact" in result


class TestModuleInfo:
    """Tests for module information tools."""

    def test_get_module_info(self):
        """Test getting detailed module information."""
        from mcp_pymetasploit3.mcp import connect, get_module_info

        mock_module = MagicMock()
        mock_module.info = {
            "name": "vsftpd 2.3.4 backdoor",
            "description": "VSFTPD 2.3.4",
            "author": ["hdm"],
            "references": [["CVE", "2011-2522"]],
        }

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_module_info("exploit", "unix/ftp/vsftpd_234_backdoor")
        assert "description" in result

    def test_get_missing_required(self):
        """Test getting missing required options."""
        from mcp_pymetasploit3.mcp import connect, get_missing_required

        mock_module = MagicMock()
        mock_module.missing_required = ["RHOSTS"]

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_missing_required("exploit", "unix/ftp/vsftpd_234_backdoor")
        assert "RHOSTS" in result

    def test_get_module_references(self):
        """Test getting module references."""
        from mcp_pymetasploit3.mcp import connect, get_module_references

        mock_module = MagicMock()
        mock_module.references = [["CVE", "2017-0143"], ["MS", "MS17-010"]]

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_module_references("exploit", "windows/smb/ms17_010_psexec")
        assert len(result) == 2


class TestDatabaseManagement:
    """Tests for database management tools."""

    def test_db_list_workspaces(self):
        """Test listing workspaces."""
        from mcp_pymetasploit3.mcp import connect, db_list_workspaces

        mock_client = MagicMock()
        mock_client.db.workspaces.list = [{"name": "default", "id": 1}]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = db_list_workspaces()
        assert len(result) == 1
        assert result[0]["name"] == "default"

    def test_db_set_workspace(self):
        """Test setting workspace."""
        from mcp_pymetasploit3.mcp import connect, db_set_workspace

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = db_set_workspace("project1")
        assert result["status"] == "set"
        assert result["workspace"] == "project1"

    def test_db_list_notes(self):
        """Test listing notes."""
        from mcp_pymetasploit3.mcp import connect, db_list_notes

        mock_client = MagicMock()
        mock_client.db.workspace.notes.list = [{"host": "192.168.1.100"}]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = db_list_notes()
        assert len(result) == 1

    def test_db_list_creds(self):
        """Test listing credentials."""
        from mcp_pymetasploit3.mcp import connect, db_list_creds

        mock_client = MagicMock()
        mock_client.db.workspace.creds.list = [{"user": "admin"}]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = db_list_creds()
        assert len(result) == 1

    def test_db_list_vulns(self):
        """Test listing vulnerabilities."""
        from mcp_pymetasploit3.mcp import connect, db_list_vulns

        mock_client = MagicMock()
        mock_client.db.workspace.vulns.list = [{"name": "vsftpd"}]
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = db_list_vulns()
        assert len(result) == 1

    def test_get_db_status(self):
        """Test getting database status."""
        from mcp_pymetasploit3.mcp import connect, get_db_status

        mock_client = MagicMock()
        mock_client.db.status = {"driver": "postgresql", "connected": True}
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_db_status()
        assert "driver" in result


class TestCoreManagement:
    """Tests for core management tools."""

    def test_core_reload_modules(self):
        """Test reloading modules."""
        from mcp_pymetasploit3.mcp import connect, core_reload_modules

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = core_reload_modules()
        assert result["status"] == "reloaded"

    def test_core_set_global(self):
        """Test setting global variable."""
        from mcp_pymetasploit3.mcp import connect, core_set_global

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = core_set_global("LHOST", "192.168.1.100")
        assert result["status"] == "set"
        assert result["var"] == "LHOST"

    def test_core_unset_global(self):
        """Test unsetting global variable."""
        from mcp_pymetasploit3.mcp import connect, core_unset_global

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = core_unset_global("LHOST")
        assert result["status"] == "unset"
        assert result["var"] == "LHOST"


class TestConsoleIO:
    """Tests for console I/O tools."""

    def test_write_console(self):
        """Test writing to console."""
        from mcp_pymetasploit3.mcp import connect, write_console

        mock_console = MagicMock()

        mock_client = MagicMock()
        mock_client.consoles.console.return_value = mock_console
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = write_console("1", "show options")
        assert result["status"] == "written"

    def test_read_console(self):
        """Test reading from console."""
        from mcp_pymetasploit3.mcp import connect, read_console

        mock_console = MagicMock()
        mock_console.read.return_value = {"data": "output", "prompt": "msf6 > "}

        mock_client = MagicMock()
        mock_client.consoles.console.return_value = mock_console
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = read_console("1")
        assert "data" in result

    def test_console_is_busy(self):
        """Test checking if console is busy."""
        from mcp_pymetasploit3.mcp import connect, console_is_busy

        mock_console = MagicMock()
        mock_console.is_busy.return_value = False

        mock_client = MagicMock()
        mock_client.consoles.console.return_value = mock_console
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = console_is_busy("1")
        assert result["busy"] is False


class TestJobManagement:
    """Tests for job management tools."""

    def test_get_job_info(self):
        """Test getting job information."""
        from mcp_pymetasploit3.mcp import connect, get_job_info

        mock_client = MagicMock()
        mock_client.jobs.info.return_value = {"name": "Exploit"}
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = get_job_info("0")
        assert "name" in result


class TestPluginManagement:
    """Tests for plugin management tools."""

    def test_load_plugin(self):
        """Test loading a plugin."""
        from mcp_pymetasploit3.mcp import connect, load_plugin

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = load_plugin("db_connector")
        assert result["status"] == "loaded"

    def test_unload_plugin(self):
        """Test unloading a plugin."""
        from mcp_pymetasploit3.mcp import connect, unload_plugin

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = unload_plugin("db_connector")
        assert result["status"] == "unloaded"


class TestSessionCommands:
    """Tests for session command tools."""

    def test_session_run_command_with_terminating(self):
        """Test running session command with terminating strings."""
        from mcp_pymetasploit3.mcp import connect, session_run_command

        mock_session = MagicMock()
        mock_session.run_with_output.return_value = "output"

        mock_client = MagicMock()
        mock_client.sessions.session.return_value = mock_session
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = session_run_command("1", "ls", terminating_strings=["#"])
        assert "output" in result

    def test_session_run_command_default(self):
        """Test running session command without terminating strings."""
        from mcp_pymetasploit3.mcp import connect, session_run_command

        mock_session = MagicMock()
        mock_session.run_shell_cmd_with_output.return_value = "output"

        mock_client = MagicMock()
        mock_client.sessions.session.return_value = mock_session
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = session_run_command("1", "whoami")
        assert "output" in result


class TestRunModuleOutput:
    """Tests for run_module_output tool."""

    def test_run_module_output(self):
        """Test running module with output."""
        from mcp_pymetasploit3.mcp import connect, run_module_output

        mock_module = MagicMock()

        mock_console = MagicMock()
        mock_console.cid = "1"
        mock_console.run_module_with_output.return_value = "exploit output"

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.consoles.console.return_value = mock_console
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = run_module_output(
            "exploit", "unix/ftp/vsftpd_234_backdoor", rhosts="192.168.1.100"
        )
        assert "output" in result


class TestEdgeCases:
    """Tests for edge cases."""

    def test_connection_refused(self):
        """Test connection refused handling."""
        from mcp_pymetasploit3.mcp import connect

        with patch(
            "mcp_pymetasploit3.mcp.MsfRpcClient",
            side_effect=Exception("Connection refused"),
        ):
            with pytest.raises(RuntimeError, match="Connection failed"):
                connect("password")

    def test_module_execution_failure(self):
        """Test module execution failure handling."""
        from mcp_pymetasploit3.mcp import connect, execute_module

        mock_module = MagicMock()
        mock_module.execute.return_value = {"job_id": None, "error": "Execution failed"}

        mock_client = MagicMock()
        mock_client.modules.use.return_value = mock_module
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        result = execute_module("exploit", "test/exploit")
        assert result.get("job_id") is None

    def test_invalid_module_type_validation(self):
        """Test invalid module type validation."""
        from mcp_pymetasploit3.mcp import connect, list_modules

        mock_client = MagicMock()
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        with pytest.raises(ValueError, match="Invalid module type"):
            list_modules("invalid_type")

    def test_list_all_module_types(self):
        """Test listing all valid module types."""
        from mcp_pymetasploit3.mcp import connect, list_modules

        mock_client = MagicMock()
        mock_client.modules.exploits = []
        mock_client.modules.auxiliary = []
        mock_client.modules.payloads = []
        mock_client.modules.post = []
        mock_client.modules.encoders = []
        mock_client.modules.nops = []
        mock_client.modules.evasion = []
        mock_client.authenticated = True

        with patch("mcp_pymetasploit3.mcp.MsfRpcClient", return_value=mock_client):
            connect("password")

        for module_type in [
            "exploit",
            "auxiliary",
            "payload",
            "post",
            "encoder",
            "nop",
            "evasion",
        ]:
            result = list_modules(module_type)
            assert isinstance(result, list)
