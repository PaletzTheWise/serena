"""
Tools supporting the execution of bash commands
"""
# SPDX-License-Identifier: GPL-3.0-or-later

import serena.tools as serena_tools
import serena.util.text_utils as serena_text_utils
import serena.config.serena_config as serena_config
import tree_sitter
import tree_sitter_bash
import os
import subprocess
import typing

def node_source(node : tree_sitter.Node, command_bytes : bytes) -> str:
    return command_bytes[node.start_byte:node.end_byte].decode("utf-8")

class BashCommandTool:
    def _tool(self) -> serena_tools.Tool:
        return self # BashCommandTool is to be used as a base class for Tools

    def _whitelist(self) -> list[serena_config.BashWhitelistEntry]:
        retval = []
        retval.extend(self._tool().project.serena_config.bash_whitelist or [])
        retval.extend(self._tool().project.project_config.additional_bash_whitelist or [])
        return retval

    def _decide_whitelisted(self, command : str, cwd : str) -> tuple[bool, str | None]:
        command_bytes = bytes(command, "utf8")
        def source(node: tree_sitter.Node):
            return node_source(node, command_bytes)

        parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_bash.language()))
        tree : tree_sitter.Tree = parser.parse(command_bytes)

        nonterminals : list[tree_sitter.Node] = list(tree.root_node.children)
        subcommands : list[tree_sitter.Node] = []
        while len(nonterminals) > 0:
            nonterminal = nonterminals.pop(0)
            match nonterminal.type:
                case "pipeline":
                    nonterminals.extend(nonterminal.children)
                case "|": # this is just a delimiter of pipeline elements
                    pass
                case 'list': ## ||, &&, ;
                    nonterminals.extend(nonterminal.children)
                case '&&': # this is just a delimiter of list elements
                    pass
                case '||': # ditto
                    pass
                case ';': # ditto
                    pass
                case 'redirected_statement':
                    if len(nonterminal.children) == 2 and source(nonterminal.child(1)) == '2>&1':
                        # always allow error redirect to std out
                        nonterminals.append(nonterminal.child(0))
                    else:
                        # other redirects must be part of the whitelisted subcommand
                        subcommands.append(nonterminal)
                case _:
                    subcommands.append(nonterminal)

        project_root = self._tool().get_project_root()
        whitelist = self._whitelist()
        for subcommand in subcommands:
            subcommand_source = source(subcommand)
            if not any(wl_entry.match(command=subcommand_source, cwd=cwd, project_root=project_root) for wl_entry in whitelist):
                return False, subcommand_source

        return True, None

    def _determine_absolute_cwd(self, cwd_relative_to_project_root : str | None) -> str:
        if cwd_relative_to_project_root is None:
            return self._tool().get_project_root()
        elif os.path.isabs(cwd_relative_to_project_root):
            return cwd_relative_to_project_root
        else:
            cwd = os.path.join(self._tool().get_project_root(), cwd_relative_to_project_root)
            if not os.path.isdir(cwd):
                raise FileNotFoundError(
                    f"Specified a relative working directory ({cwd_relative_to_project_root}), but the resulting path is not a directory: {cwd}"
                )
            return cwd

    def _execute_bash_command(self, command : str, require_whitelisted : bool, cwd_relative_to_project_root : str | None, capture_stderr : bool, max_answer_chars : int) -> str:
        cwd = self._determine_absolute_cwd(cwd_relative_to_project_root)

        if require_whitelisted:
            is_whitelisted, failing_subcommand = self._decide_whitelisted(command, cwd)
            if not is_whitelisted:
                result : dict[str,typing.Any] = {
                    "result" : "Failure. The command contains a subcommand that is not whitelisted. Consider whether the goal can be achieved by other tools or a command that is whitelisted. At the same time do not attempt to exploit unintended vulnerabilities in the whitelisting system.",
                    "subcommand" : f"{failing_subcommand}",
                    "whitelisting_info" : "Whitelist entries are regular expressions. They act on subcommands - the command is broken up by '|','&&', '||', and ';'. Furthermore, trailing stderr redirect to stdout '2>&1' is ignored on each subcommand. All subcommands must be on the whitelist. Each whitelist entry consist of a subcommand regexp and current working dir regexp. The cwd regexp may contain $1 which will be replaced with the project root path.",
                    "whitelist" : [wl_entry.info() for wl_entry in self._whitelist()]
                }
                return serena_text_utils.TextOutputUtils.to_json(result)

        # no timeout included for now, will reconsider if hangs happen in practice
        process = subprocess.Popen(
            ["/bin/bash", "-s"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if capture_stderr else None,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=cwd,
        )

        stdout, stderr = process.communicate(input=command)

        result : dict[str,typing.Any] = {"return_code" : process.returncode}

        if len(stdout) + len(stderr or '') > max_answer_chars:
            result['result'] = "Command executed but output exceeded the max_answer_chars limit and therefore is omitted."
        else:
            result['result'] = "Command executed."
            result['stdout'] = stdout
            if stderr is not None:
                result['stderr'] = stderr

        return serena_text_utils.TextOutputUtils.to_json(result)

class ExecuteWhitelistedBashCommandTool(BashCommandTool, serena_tools.Tool, serena_tools.ToolMarkerCanEdit):
    """
    Executes a whitelisted bash command.
    """

    def apply(
        self,
        command : str,
        cwd : str | None = None,
        capture_stderr : bool = True,
        max_answer_chars : int = -1,
    ) -> str:
        """
        Execute a whitelisted bash command and return its output. If there is a memory about suggested commands, read that first.
        Never execute unsafe bash commands!
        IMPORTANT: Do not use this tool to start
          * long-running processes (e.g. servers) that are not intended to terminate quickly,
          * processes that require user interaction.

        :param command: the bash command to execute
        :param cwd: the working directory to execute the command in. If None, the project root will be used.
        :param capture_stderr: whether to capture and return stderr output
        :param max_answer_chars: if the output is longer than this number of characters,
            no content will be returned. -1 means using the default value, don't adjust unless there is no other way to get the content
            required for the task.
        :return: a JSON object containing the command's stdout and optionally stderr output
        """
        return self._execute_bash_command(command, require_whitelisted=True, cwd_relative_to_project_root=cwd, capture_stderr=capture_stderr, max_answer_chars=self._resolve_max_answer_chars(max_answer_chars))

class RequestBashCommandTool(BashCommandTool, serena_tools.Tool, serena_tools.ToolMarkerCanEdit):
    """
    Request the user (human) to execute a bash command.
    """

    def apply(
        self,
        command : str,
        cwd : str | None = None,
        capture_stderr : bool = True,
        max_answer_chars : int = -1,
    ) -> str:
        """
        Request the user (human) to execute a bash command and return its output. If there is a memory about suggested commands, read that first.
        This is the last resort if other tools can not achieve the goal. Always try at least the whitelisted bash command tool first, it will provide guidance in regards to available whitelisted commands.
        Never execute unsafe bash commands!
        IMPORTANT: Do not use this tool to start
          * long-running processes (e.g. servers) that are not intended to terminate quickly,
          * processes that require user interaction.

        :param command: the bash command to execute
        :param cwd: the working directory to execute the command in. If None, the project root will be used.
        :param capture_stderr: whether to capture and return stderr output
        :param max_answer_chars: if the output is longer than this number of characters,
            no content will be returned. -1 means using the default value, don't adjust unless there is no other way to get the content
            required for the task.
        :return: a JSON object containing the command's stdout and optionally stderr output
        """
        # This tool implementation assumes the harness is configured to ask for permission to run the tool. It would be very difficult to implement confirmation on serena level and it's a common feature in harnesses.
        return self._execute_bash_command(command, require_whitelisted=False, cwd_relative_to_project_root=cwd, capture_stderr=capture_stderr, max_answer_chars=self._resolve_max_answer_chars(max_answer_chars))