"""Regenerate the installed completion scripts from public command syntax."""

import json
import shlex
import sys
from pathlib import Path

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
_RUN = ("--profile", "--instance")
_CHECK = (
    "--host",
    "--profile",
    "--model",
    "--preset",
    "--entry",
    "--evidence",
    "--surface",
    "--instance",
    "-C",
    *_CWD_JSON,
)
_SURFACES = (
    "terminal-tui",
    "t3-rpc",
    "headless-print",
    "headless-json",
    "codex-app-server",
    "codex-exec",
    "agy-acp",
)
_NATIVE = ("--host", "--target", "-C", *_CWD_JSON)
_MUX_STATUS = ("--backend", "--cwd", "-C", "--json")
_MUX_OPEN = (*_MUX_STATUS, "--split", "--window", "--size", "--title", "--no-focus")
_MUX_OPTIONS = {
    "status": _MUX_STATUS,
    "open": _MUX_OPEN,
    "run": (*_MUX_OPEN, "--wait"),
}
_PRESET_CHANGE = ("--dry-run", "--accept-plan", "--json")
_PRESET_OPTIONS = {
    "apply": (
        "--revision",
        "--instance",
        "--source",
        "--cwd",
        "--approval",
        "--review-model",
        *_PRESET_CHANGE,
    ),
    "remove": _PRESET_CHANGE,
    "recover": _PRESET_CHANGE,
}
_RUN_HOSTS = ("pi", "codex", "agy")
_BOOTSTRAP_HOSTS = ("pi", "codex", "agy")
_BOOTSTRAP_ENUMS = {"--instance": ("native", "managed"), "--profile": ("clean", "daily")}
_BOOTSTRAP_GUARDRAILS_OPTIONS = ("--with-guardrails", "--guardrails", "--guardrails-source")
_PI_THEMES = ("lytmode", "mocha", "tide", "system")
_PUBLIC_OPTIONS = {
    "run": _RUN,
    "check": _CHECK,
    "doctor": _CHECK,
    "preset": (),
    "init": _CWD_JSON,
    "bootstrap": (
        "--profile",
        "--instance",
        "--instance-name",
        "--model",
        "--cwd",
        "--dry-run",
        "--yes",
        "--accept-plan",
        "--json",
    ),
    "grant": ("--revoke", "--scope", "-C", *_CWD_JSON),
    "export-bin": (
        "--bin-dir",
        "--dry-run",
        "--prune",
        "--force",
        "--include-unverified",
        "--json",
    ),
    "claim": (*_NATIVE, "--accept-current"),
    "release": _NATIVE,
    "sync": (*_NATIVE, "--yes", "--profile", "--prune-retired-tombstones"),
    "recover": _NATIVE,
    "import": ("--host", "--dry-run", "--apply", "--yes", "--accept-plan", "--json"),
    "model": (),
    "mux": (),
    "review": (
        "--base",
        "--head",
        "--path",
        "--focus",
        "--annotations",
        "--target",
        "--backend",
        "--cwd",
        "-C",
        "--wait",
        "--json",
    ),
    "completion": (),
}
_MODEL_OPTIONS = {
    "list": ("--host", *_CWD_JSON),
    "status": ("--host", *_CWD_JSON),
    "set": ("--scope", "--host", *_CWD_JSON),
}
_REVIEW_TARGETS = ("pane", "window", "direct")
_ENUMS = {
    "--host": _HOST_IDS,
    "--surface": _SURFACES,
    "--target": _TARGET_IDS,
    "--scope": ("project",),
    "--evidence": ("-",),
    "--backend": ("rex", "tmux", "zellij"),
    "--split": ("right", "left", "above", "below"),
    "--approval": ("manual", "smart"),
}
_FREE_FORM_OPTIONS = (
    "--bin-dir",
    "--cwd",
    "-C",
    "--profile",
    "--model",
    "--guardrails-source",
    "--preset",
    "--revision",
    "--instance",
    "--instance-name",
    "--source",
    "--review-model",
    "--accept-plan",
    "--entry",
    "--size",
    "--title",
    "--base",
    "--head",
    "--path",
    "--focus",
    "--annotations",
)
_TAKES_VALUE = {*_FREE_FORM_OPTIONS, *_ENUMS}
_BOOTSTRAP_VALUE_OPTIONS = (
    *(
        flag
        for flag in (*_PUBLIC_OPTIONS["bootstrap"], *_BOOTSTRAP_GUARDRAILS_OPTIONS)
        if flag in _TAKES_VALUE
    ),
    "--theme",
)


def _bash_or_zsh(shell: str) -> str:
    commands = " ".join((*_PUBLIC_OPTIONS, *_HELP))
    help_options = " ".join(_HELP)
    shells = " ".join(SHELLS)
    options = "\n".join(
        f"      {command}) candidates='{' '.join((*options, *_HELP))}' ;;"
        for command, options in _PUBLIC_OPTIONS.items()
        if command not in {"model", "mux", "preset", "completion"}
    )
    nested = []
    for command, choices in (
        ("model", _MODEL_OPTIONS),
        ("mux", _MUX_OPTIONS),
        ("preset", _PRESET_OPTIONS),
    ):
        subcommands = " ".join((*choices, *_HELP))
        suboptions = "\n".join(
            f"            {subcommand}) candidates='{' '.join((*flags, *_HELP))}' ;;"
            for subcommand, flags in choices.items()
        )
        nested.append(f"""      {command})
        if (( index == 2 )); then
          candidates='{subcommands}'
        else
          case "$subcommand" in
{suboptions}
          esac
        fi
        ;;""")
    nested_options = "\n".join(nested)
    enums = "\n".join(
        f"        {flag}) candidates='{' '.join(values)}' ;;"
        for flag, values in _ENUMS.items()
        if flag not in {"--scope", "--target"}
    )
    local_enums = "\n".join(
        f"          {flag}) candidates='{' '.join(values)}' ;;"
        for flag, values in _BOOTSTRAP_ENUMS.items()
    )
    value_options = "|".join(sorted(_TAKES_VALUE))
    body = f"""  if (( index == 1 )); then
    candidates='{commands}'
  else
    case "$command" in
{options}
      completion) candidates='{shells} {help_options}' ;;
{nested_options}
    esac
    if [[ "$command" == bootstrap ]]; then
      local bootstrap_host='' bootstrap_profile='' bootstrap_instance=''
      local bootstrap_option='' token option value
      local bootstrap_guardrails=0
      for (( i = 2; i < index; i++ )); do
        token="${{arguments[i + offset]}}"
        if [[ -n "$bootstrap_option" ]]; then
          if [[ "$token" == = ]]; then
            continue
          fi
          option="$bootstrap_option"
          bootstrap_option=''
          value="$token"
        else
          case "$token" in
            --*=*) option="${{token%%=*}}"; value="${{token#*=}}" ;;
            {"|".join(_BOOTSTRAP_VALUE_OPTIONS)}) bootstrap_option="$token"; continue ;;
            {"|".join(_BOOTSTRAP_HOSTS)}) bootstrap_host="$token"; continue ;;
            *) continue ;;
          esac
        fi
        case "$option" in
          --profile) bootstrap_profile="$value" ;;
          --instance) bootstrap_instance="$value" ;;
        esac
      done
      previous="$bootstrap_option"
      if (( index == 2 )); then
        candidates='{" ".join((*_PUBLIC_OPTIONS["bootstrap"], *_HELP, *_BOOTSTRAP_HOSTS))}'
      elif [[ "$bootstrap_host" == pi && "$bootstrap_profile" != clean ]]; then
        bootstrap_guardrails=1
        candidates+=' {" ".join(_BOOTSTRAP_GUARDRAILS_OPTIONS)}'
        if [[ "$bootstrap_instance" != native ]]; then
          candidates+=' --theme'
        fi
      fi
      if [[ "$current" == = && -n "$previous" ]]; then
        current=''
      elif [[ "$current" == --*=* && -z "$previous" ]]; then
        case "${{current%%=*}}" in
          {"|".join(_BOOTSTRAP_VALUE_OPTIONS)})
            previous="${{current%%=*}}"
            prefix="$previous="
            current="${{current#*=}}"
            ;;
        esac
      fi
      if [[ "$previous" == --theme && " $candidates " != *' --theme '* ]]; then
        candidates=''
      fi
    fi
    if [[ "$command" == run || "$command" == check || "$command" == doctor ]]; then
      local expect='' seen_host='' token
      for (( i = 2; i < index; i++ )); do
        token="${{arguments[i + offset]}}"
        if [[ -n "$expect" ]]; then
          if [[ "$token" == = ]]; then
            continue
          fi
          expect=''
          continue
        fi
        case "$token" in
          {value_options}) expect="$token" ;;
          --*=*) ;;
          {"|".join(_RUN_HOSTS)}) seen_host="$token" ;;
        esac
      done
      previous="$expect"
      if [[ "$current" == = && -n "$expect" ]]; then
        current=''
      fi
      if [[ "$current" == --*=* ]] && [[ -z "$expect" ]]; then
        previous="${{current%%=*}}"
        prefix="$previous="
        current="${{current#*=}}"
      fi
      if [[ "$command" == run && -z "$seen_host" && -z "$previous" ]]; then
        candidates="$candidates {" ".join(_RUN_HOSTS)}"
      fi
    fi
    if [[ " $candidates " == *" $previous "* ]]; then
      case "$previous" in
{enums}
        --scope)
          candidates=''
          if [[ "$command" == model ]]; then
            candidates='{" ".join(_ENUMS["--scope"])}'
          fi
          ;;
        --target)
          if [[ "$command" == review ]]; then
            candidates='{" ".join(_REVIEW_TARGETS)}'
          else
            candidates='{" ".join(_ENUMS["--target"])}'
          fi
          ;;
        {"|".join(_FREE_FORM_OPTIONS)}) candidates='' ;;
      esac
    fi
    if [[ "$command" == run || "$command" == check || "$command" == doctor ]]; then
      if [[ "$previous" == --profile ]]; then
        candidates='clean daily'
      elif [[ -n "$prefix" && " $candidates " == *" $previous "* ]]; then
        candidates=''
      fi
    fi
    if [[ "$command" == bootstrap ]]; then
      case "$previous" in
{local_enums}
        --theme)
          if [[ " $candidates " == *' --theme '* ]]; then
            candidates='{" ".join(_PI_THEMES)}'
          fi
          ;;
      esac
    fi
  fi
"""
    if shell == "bash":
        guard = """  local i=1
  while (( i < index )); do
    if [[ "${COMP_WORDS[i]-}" == "--" ]]; then
      COMPREPLY=()
      return 0
    fi
    (( i += 1 ))
  done
"""
        return (
            """_sheba_complete() {
  local -a arguments=("${COMP_WORDS[@]}")
  local offset=0
  local index=$COMP_CWORD command="${COMP_WORDS[1]-}" subcommand="${COMP_WORDS[2]-}"
  local previous="${COMP_WORDS[COMP_CWORD - 1]-}" candidates=''
  local current="${COMP_WORDS[COMP_CWORD]-}" prefix='' match
"""
            + guard
            + body
            + """  COMPREPLY=()
  if [[ "$command" == bootstrap && "$previous" == --guardrails-source ]]; then
    if [[ "$bootstrap_guardrails" == 1 ]]; then
      while IFS= read -r match; do
        COMPREPLY+=("$prefix$match")
      done < <(compgen -d -- "$current")
    fi
    return 0
  fi
  if [[ -n "$candidates" ]]; then
    while IFS= read -r match; do
      COMPREPLY+=("$prefix$match")
    done < <(compgen -W "$candidates" -- "$current")
  fi
  return 0
}
complete -F _sheba_complete sheba
"""
        )
    guard = """  local i=2
  while (( i < CURRENT )); do
    if [[ "${words[i]}" == "--" ]]; then
      return 0
    fi
    (( i += 1 ))
  done
"""
    return (
        """#compdef sheba

_sheba_complete() {
  emulate -L zsh
  local -a arguments=("${words[@]}")
  local offset=1
  local index=$((CURRENT - 1)) command="${words[2]}" subcommand="${words[3]}"
  local previous="${words[CURRENT - 1]}" candidates=''
  local current="${words[CURRENT]}" prefix=''
"""
        + guard
        + body
        + """  if [[ "$command" == bootstrap && "$previous" == --guardrails-source ]]; then
    if [[ "$bootstrap_guardrails" == 1 ]]; then
      if [[ -n "$prefix" ]]; then
        compset -P "$prefix"
      fi
      # _path_files uses extended glob qualifiers after emulate resets the options.
      setopt extendedglob
      _files -/
    fi
    return 0
  fi
  if [[ -n "$candidates" ]]; then
    if [[ -n "$prefix" ]]; then
      compset -P '*='
    fi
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
        f"""function __sheba_context
    set -l tokens (commandline -opc)
    if contains -- -- $tokens
        return 1
    end
    if test (count $argv) -eq 1; and test "$argv[1]" = root
        test (count $tokens) -eq 1
    else if test (count $tokens) -eq 1
        return 1
    else if test (count $argv) -eq 2
        test (count $tokens) -ge 3
        and test "$tokens[2]" = "$argv[1]"
        and test "$tokens[3]" = "$argv[2]"
    else if test "$argv[1]" = run-host
        test "$tokens[2]" = run; or return 1
        set -l expect_value 0
        for token in $tokens[3..-1]
            if test $expect_value -eq 1
                set expect_value 0
            else if contains -- "$token" --profile --instance
                set expect_value 1
            else if contains -- "$token" pi codex agy
                return 1
            end
        end
        test $expect_value -eq 0
    else if test "$argv[1]" = bootstrap-host
        test (count $tokens) -eq 2; and test "$tokens[2]" = bootstrap
    else if contains -- "$argv[1]" bootstrap-theme bootstrap-guardrails
        test "$tokens[2]" = bootstrap; or return 1
        set -l host
        set -l profile
        set -l instance
        set -l expect
        for token in $tokens[3..-1]
            set -l option
            set -l value
            if test -n "$expect"
                set option "$expect"
                set expect ''
                set value "$token"
            else if string match -q -- '--*=*' "$token"
                set -l pair (string split -m 1 -- = "$token")
                set option "$pair[1]"
                set value "$pair[2]"
            else if contains -- "$token" {" ".join(_BOOTSTRAP_VALUE_OPTIONS)}
                set expect "$token"
            else if contains -- "$token" pi codex agy
                set host "$token"
            end
            switch "$option"
                case --profile
                    set profile "$value"
                case --instance
                    set instance "$value"
            end
        end
        test "$host" = pi; and test "$profile" != clean; or return 1
        test "$argv[1]" = bootstrap-guardrails; or test "$instance" != native
    else if contains -- "$argv[1]" model mux preset
        test (count $tokens) -eq 2; and test "$tokens[2]" = "$argv[1]"
    else
        test (count $argv) -eq 1; and test "$tokens[2]" = "$argv[1]"
    end
end""",
        "complete -c sheba -f",
        f"complete -c sheba -n '__sheba_context root' -a '{' '.join(_PUBLIC_OPTIONS)}'",
        f"complete -c sheba -n '__sheba_context model' -a '{' '.join(_MODEL_OPTIONS)}'",
        f"complete -c sheba -n '__sheba_context mux' -a '{' '.join(_MUX_OPTIONS)}'",
        f"complete -c sheba -n '__sheba_context preset' -a '{' '.join(_PRESET_OPTIONS)}'",
        f"complete -c sheba -n '__sheba_context completion' -a '{' '.join(SHELLS)}'",
        f"complete -c sheba -n '__sheba_context run-host' -a '{' '.join(_RUN_HOSTS)}'",
        f"complete -c sheba -n '__sheba_context bootstrap-host' -a '{' '.join(_BOOTSTRAP_HOSTS)}'",
        f"complete -c sheba -n '__sheba_context bootstrap-theme' -l theme -r -f "
        f"-a '{' '.join(_PI_THEMES)}'",
    ]
    command_options = {
        "root": (),
        **_PUBLIC_OPTIONS,
        **{f"model {subcommand}": options for subcommand, options in _MODEL_OPTIONS.items()},
        **{f"mux {subcommand}": options for subcommand, options in _MUX_OPTIONS.items()},
        **{f"preset {subcommand}": options for subcommand, options in _PRESET_OPTIONS.items()},
    }
    for command, options in command_options.items():
        for flag in (*options, *_HELP):
            option = f"-l {flag[2:]}" if flag.startswith("--") else f"-s {flag[1:]}"
            if flag in _TAKES_VALUE:
                option += " -r -f"
            values = _ENUMS.get(flag)
            if command == "bootstrap" and flag in _BOOTSTRAP_ENUMS:
                values = _BOOTSTRAP_ENUMS[flag]
            elif command in ("run", "check", "doctor") and flag == "--profile":
                values = ("clean", "daily")
            elif command == "grant" and flag == "--scope":
                values = None
            elif command == "review" and flag == "--target":
                values = _REVIEW_TARGETS
            if values:
                option += f" -a '{' '.join(values)}'"
            lines.append(f"complete -c sheba -n '__sheba_context {command}' {option}")
    for flag in _BOOTSTRAP_GUARDRAILS_OPTIONS:
        option = f"-l {flag[2:]}"
        if flag == "--guardrails-source":
            option += " -r -f -a '(__fish_complete_directories)'"
        lines.append(f"complete -c sheba -n '__sheba_context bootstrap-guardrails' {option}")
    return "\n".join(lines) + "\n"


def completion_script(shell: str) -> str:
    """Return a static completion script for an already validated shell."""
    return _fish() if shell == "fish" else _bash_or_zsh(shell)


_ROOT = Path(__file__).resolve().parents[1]
_START = "# BEGIN GENERATED COMPLETIONS"
_END = "# END GENERATED COMPLETIONS"


def render_python(scripts: dict[str, str]) -> str:
    lines = [
        _START,
        f"_HOST_IDS = ({', '.join(map(json.dumps, _HOST_IDS))})",
        "_TARGET_IDS = (",
        *(f"    {json.dumps(target)}," for target in _TARGET_IDS),
        ")",
        "_SCRIPTS = {",
    ]
    for shell, script in scripts.items():
        assert '"""' not in script and script.endswith("\n")
        lines.append(f'    "{shell}": r"""{script}""",')
    return "\n".join([*lines, "}", _END])


def render_launcher(scripts: dict[str, str]) -> str:
    return "\n".join(
        [
            _START,
            *(
                f"                {shell}) completion={shlex.quote(script)} ;;"
                for shell, script in scripts.items()
            ),
            _END,
        ]
    )


def main() -> int:
    scripts = {shell: completion_script(shell) for shell in SHELLS}
    check = sys.argv[1:] == ["--check"]
    stale = []
    for name, generated in (
        ("src/sheba/completion.py", render_python(scripts)),
        ("scripts/sheba", render_launcher(scripts)),
    ):
        target = _ROOT / name
        source = target.read_text(encoding="utf-8")
        start = source.index(_START)
        end = source.index(_END, start) + len(_END)
        updated = source[:start] + generated + source[end:]
        if source == updated:
            continue
        if check:
            stale.append(name)
        else:
            target.write_text(updated, encoding="utf-8")
    if stale:
        paths = ", ".join(stale)
        print(f"Run python scripts/render-completion.py to refresh {paths}", file=sys.stderr)
    return int(bool(stale))


if __name__ == "__main__":
    raise SystemExit(main())
