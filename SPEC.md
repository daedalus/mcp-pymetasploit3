# SPEC.md — mcp-pymetasploit3

## Purpose
An MCP server that exposes all functionality from pymetasploit3 (version 1.0.6), allowing LLMs to interact with Metasploit Framework through the msfrpc protocol. The server provides tools for managing exploits, payloads, sessions, consoles, and executing Metasploit modules remotely.

## Scope
- In scope: All pymetasploit3 MsfRpcClient functionality exposed as MCP tools
- Out scope: Direct Metasploit execution without RPC, GUI functionality

## Public API / Interface

### MCP Server
- Name: `mcp-pymetasploit3`
- Transport: stdio
- Protocol: JSON-RPC via msfrpc

### Tools

#### Connection Management
- `connect`: Connect to Metasploit RPC server
- `disconnect`: Disconnect from RPC server
- `get_client_info`: Get current connection status

#### Module Management
- `list_modules`: List available modules (exploits, auxiliaries, payloads, post, encoder, nop)
- `use_module`: Load a specific module
- `get_module_info`: Get module description, options, targets, payloads
- `set_module_option`: Set module option value
- `get_module_options`: Get all options for a module
- `get_missing_required`: Get required options not yet set
- `execute_module`: Execute a loaded module

#### Payload Generation
- `create_payload`: Create and generate a payload
- `get_payload_options`: Get payload configuration options
- `set_payload_option`: Set payload option

#### Session Management
- `list_sessions`: List all active sessions
- `get_session_info`: Get information about a specific session
- `interact_session`: Interact with a session (write/read)
- `session_run_command`: Run command and get output
- `stop_session`: Stop/close a session

#### Console Management
- `create_console`: Create a new Metasploit console
- `destroy_console`: Destroy a console
- `write_console`: Write command to console
- `read_console`: Read console output
- `console_is_busy`: Check if console is executing
- `run_module_output`: Execute module and return output

#### Core/Framework
- `get_version`: Get Metasploit framework version
- `get_db_status`: Get database connection status
- `list_jobs`: List running jobs
- `stop_job`: Stop a running job
- `list_plugins`: List loaded plugins
- `load_plugin`: Load a plugin
- `unload_plugin`: Unload a plugin

### Resources
- `session://list`: Current session list
- `console://{id}`: Console output
- `module://{type}/{name}`: Module information

## Data Formats
- Connection: host (str), port (int), ssl (bool), password (str)
- Module options: dict of option name to value
- Sessions: dict with session ID to session info
- Console output: raw string data

## Edge Cases
1. Connection refused - handle and return error
2. Authentication failure - return clear error message
3. Module execution failure - return job_id=None with error
4. Session not found - return appropriate error
5. Console busy - handle busy state correctly
6. Invalid module type - validate and reject

## Performance & Constraints
- Timeout: 300s default for session commands
- SSL: Required for secure connections by default
- Concurrent: Support multiple consoles

## Dependencies
- pymetasploit3>=1.0.6
- fastmcp