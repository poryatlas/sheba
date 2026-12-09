"""Generate shell completion from public command syntax alone."""

from __future__ import annotations

SHELLS = ("zsh", "bash", "fish")
_HOST_IDS = ("pi", "codex", "dsh", "agy")
_TARGET_IDS = (
    "project_models",
    "project_settings",
    "user_config",
    "user_mcp_config",
    "user_plugins",
)
_HELP = ("--help", "-h")
_CWD_JSON = ("--cwd", "--json")
_CHECK = ("--host", "--profile", "--model", "--entry", "--evidence", "-C", *_CWD_JSON)
_NATIVE = ("--host", "--target", "-C", *_CWD_JSON)
_PUBLIC_OPTIONS = {
    "check": _CHECK,
    "doctor": _CHECK,
    "init": _CWD_JSON,
    "grant": ("--revoke", "--scope", "-C", *_CWD_JSON),
    "export-bin": ("--bin-dir", "--dry-run", "--prune", "--force", "--json"),
    "claim": (*_NATIVE, "--accept-current"),
    "release": _NATIVE,
    "sync": (*_NATIVE, "--yes", "--profile", "--prune-retired-tombstones"),
    "recover": _NATIVE,
    "import": ("--host", "--dry-run", "--json"),
    "model": (),
    "completion": (),
}
_MODEL_SET = ("--scope", "--host", *_CWD_JSON)
_ENUMS = {
    "--host": _HOST_IDS,
    "--target": _TARGET_IDS,
    "--scope": ("project",),
    "--evidence": ("-",),
}
_TAKES_VALUE = {"--bin-dir", "--cwd", "-C", "--profile", "--model", "--entry", *_ENUMS}


def _bash_or_zsh(shell: str) -> str:
    commands = " ".join((*_PUBLIC_OPTIONS, *_HELP))
    help_options = " ".join(_HELP)
    shells = " ".join(SHELLS)
    command_options = [
        f"      {command}) candidates='{' '.join((*options, *_HELP))}' ;;"
        for command, options in _PUBLIC_OPTIONS.items()
        if command not in {"model", "completion"}
    ]
    enum_options = [
        f"      {flag}) candidates='{' '.join(values)}' ;;"
        for flag, values in _ENUMS.items()
        if flag != "--scope"
    ]
    enum_options.append(
        "      --scope)\n"
        "        candidates=''\n"
        '        if [[ "$command" == model && "$subcommand" == set ]]; then\n'
        "          candidates='project'\n"
        "        fi\n"
        "        ;;"
    )
    enum_options.append("      --bin-dir|--cwd|-C|--profile|--model|--entry) candidates='' ;;")
    options = "\n".join(command_options)
    enums = "\n".join(enum_options)
    body = f"""  if (( index == 1 )); then
    candidates='{commands}'
  else
    case "$command" in
{options}
      completion) candidates='{shells} {help_options}' ;;
      model)
        if (( index == 2 )); then
          candidates='set {help_options}'
        elif [[ "$subcommand" == set ]]; then
          candidates='{" ".join((*_MODEL_SET, *_HELP))}'
        fi
        ;;
    esac
    case "$previous" in
{enums}
    esac
  fi
"""
    if shell == "bash":
        return (
            """_sheba_complete() {
  local index=$COMP_CWORD command="${COMP_WORDS[1]-}" subcommand="${COMP_WORDS[2]-}"
  local previous="${COMP_WORDS[COMP_CWORD - 1]}" candidates=''
"""
            + body
            + """  COMPREPLY=()
  if [[ -n "$candidates" ]]; then
    COMPREPLY=( $(compgen -W "$candidates" -- "${COMP_WORDS[COMP_CWORD]-}") ) || return 0
  fi
  return 0
}
complete -F _sheba_complete sheba
"""
        )
    return (
        """#compdef sheba

_sheba_complete() {
  local index=$((CURRENT - 1)) command="${words[2]}" subcommand="${words[3]}"
  local previous="${words[CURRENT - 1]}" candidates=''
"""
        + body
        + """  if [[ -n "$candidates" ]]; then
    compadd -- ${=candidates}
  fi
}
if [[ "$funcstack[1]" == _sheba ]]; then
  _sheba_complete "$@"
else
  compdef _sheba_complete sheba
fi
"""
    )


def _fish() -> str:
    lines = [
        """function __sheba_context
    set -l tokens (commandline -opc)
    if test (count $tokens) -eq 1
        test "$argv[1]" = root
    else if test "$tokens[2]" = model; and test (count $tokens) -ge 3; and test "$tokens[3]" = set
        test "$argv[1]" = model-set
    else
        test "$tokens[2]" = "$argv[1]"
    end
end""",
        "complete -c sheba -f",
        f"complete -c sheba -n '__sheba_context root' -a '{' '.join(_PUBLIC_OPTIONS)}'",
        "complete -c sheba -n '__sheba_context model' -a set",
        f"complete -c sheba -n '__sheba_context completion' -a '{' '.join(SHELLS)}'",
    ]
    for command, options in (("root", ()), *_PUBLIC_OPTIONS.items(), ("model-set", _MODEL_SET)):
        for flag in (*options, *_HELP):
            option = f"-l {flag[2:]}" if flag.startswith("--") else f"-s {flag[1:]}"
            if flag in _TAKES_VALUE or (command == "grant" and flag == "--scope"):
                option += " -r"
            values = _ENUMS.get(flag)
            if command == "grant" and flag == "--scope":
                values = None
            if values:
                option += f" -a '{' '.join(values)}'"
            lines.append(f"complete -c sheba -n '__sheba_context {command}' {option}")
    return "\n".join(lines) + "\n"


def completion_script(shell: str) -> str:
    """Return a static completion script for an already validated shell."""
    return _fish() if shell == "fish" else _bash_or_zsh(shell)


def emit_completion(shell: str) -> int:
    """Write a completion script without loading command or host configuration."""
    import sys

    from sheba._stdio import write_text

    try:
        write_text(sys.stdout, completion_script(shell))
    except (OSError, ValueError):
        from sheba.cli import _print_output_error

        return _print_output_error(as_json=False)
    return 0


def try_completion(argv: list[str]) -> int | None:
    """Handle the two-argument form, leaving other syntax to the CLI parser."""
    if len(argv) == 2 and argv[0] == "completion" and argv[1] in SHELLS:
        return emit_completion(argv[1])
    return None
