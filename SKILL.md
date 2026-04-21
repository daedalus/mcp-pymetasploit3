# MCP PyMetasploit3

MCP server for Metasploit Framework via pymetasploit3.

## When to use this skill

Use this skill when you need to:
- Interact with Metasploit Framework
- Search and execute exploits
- Manage sessions
- Use auxiliary modules

## Tools

**Connection:**
- `connect`, `disconnect`, `get_client_info`

**Module Management:**
- `list_modules`, `use_module`, `get_module_info`
- `get_module_options`, `set_module_option`
- `get_missing_required`, `execute_module`
- `get_module_targets`, `set_module_target`

**Payload Generation:**
- `generate_payload`

**Session Management:**
- `list_sessions`, `get_session_info`
- `interact_session`, `session_run_command`, `stop_session`

**Console:**
- `create_console`, `destroy_console`
- `write_console`, `read_console`

**Database:**
- `get_db_status`, `db_list_workspaces`
- `db_list_hosts`, `db_list_services`
- `db_list_notes`, `db_list_creds`, `db_list_vulns`

**Jobs/Plugins:**
- `list_jobs`, `stop_job`, `get_job_info`
- `list_plugins`, `load_plugin`, `unload_plugin`

## Install

```bash
pip install mcp-pymetasploit3
```

Requires: Metasploit Framework with msfrpc running