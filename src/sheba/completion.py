"""Emit shell completion from public command syntax alone."""

# ruff: noqa: E501
# Refresh this data with python scripts/render-completion.py.
# BEGIN GENERATED COMPLETIONS
_HOST_IDS = ("pi", "codex", "dsh", "agy")
_TARGET_IDS = (
    "project_models",
    "project_settings",
    "user_config",
    "user_mcp_config",
    "user_plugins",
)
_SCRIPTS = {
    "zsh": r"""#compdef sheba

_sheba_complete() {
  emulate -L zsh
  local -a arguments=("${words[@]}")
  local offset=1
  local index=$((CURRENT - 1)) command="${words[2]}" subcommand="${words[3]}"
  local previous="${words[CURRENT - 1]}" candidates=''
  local current="${words[CURRENT]}" prefix=''
  local i=2
  while (( i < CURRENT )); do
    if [[ "${words[i]}" == "--" ]]; then
      return 0
    fi
    (( i += 1 ))
  done
  if (( index == 1 )); then
    candidates='run check doctor preset init bootstrap grant export-bin claim release sync recover import model mux review completion --help -h'
  else
    case "$command" in
      run) candidates='--profile --instance --help -h' ;;
      check) candidates='--host --profile --model --preset --entry --evidence --surface --instance -C --cwd --json --help -h' ;;
      doctor) candidates='--host --profile --model --preset --entry --evidence --surface --instance -C --cwd --json --help -h' ;;
      init) candidates='--cwd --json --help -h' ;;
      bootstrap) candidates='--profile --instance --instance-name --model --cwd --dry-run --yes --accept-plan --json --help -h' ;;
      grant) candidates='--revoke --scope -C --cwd --json --help -h' ;;
      export-bin) candidates='--bin-dir --dry-run --prune --force --include-unverified --json --help -h' ;;
      claim) candidates='--host --target -C --cwd --json --accept-current --help -h' ;;
      release) candidates='--host --target -C --cwd --json --help -h' ;;
      sync) candidates='--host --target -C --cwd --json --yes --profile --prune-retired-tombstones --help -h' ;;
      recover) candidates='--host --target -C --cwd --json --help -h' ;;
      import) candidates='--host --dry-run --apply --yes --accept-plan --json --help -h' ;;
      review) candidates='--base --head --path --focus --annotations --target --backend --cwd -C --wait --json --help -h' ;;
      completion) candidates='zsh bash fish --help -h' ;;
      model)
        if (( index == 2 )); then
          candidates='list status set --help -h'
        else
          case "$subcommand" in
            list) candidates='--host --cwd --json --help -h' ;;
            status) candidates='--host --cwd --json --help -h' ;;
            set) candidates='--scope --host --cwd --json --help -h' ;;
          esac
        fi
        ;;
      mux)
        if (( index == 2 )); then
          candidates='status open run --help -h'
        else
          case "$subcommand" in
            status) candidates='--backend --cwd -C --json --help -h' ;;
            open) candidates='--backend --cwd -C --json --split --window --size --title --no-focus --help -h' ;;
            run) candidates='--backend --cwd -C --json --split --window --size --title --no-focus --wait --help -h' ;;
          esac
        fi
        ;;
      preset)
        if (( index == 2 )); then
          candidates='apply remove recover --help -h'
        else
          case "$subcommand" in
            apply) candidates='--revision --instance --source --cwd --approval --review-model --dry-run --accept-plan --json --help -h' ;;
            remove) candidates='--dry-run --accept-plan --json --help -h' ;;
            recover) candidates='--dry-run --accept-plan --json --help -h' ;;
          esac
        fi
        ;;
    esac
    if [[ "$command" == bootstrap ]]; then
      local bootstrap_host='' bootstrap_profile='' bootstrap_instance=''
      local bootstrap_option='' token option value
      local bootstrap_guardrails=0
      for (( i = 2; i < index; i++ )); do
        token="${arguments[i + offset]}"
        if [[ -n "$bootstrap_option" ]]; then
          if [[ "$token" == = ]]; then
            continue
          fi
          option="$bootstrap_option"
          bootstrap_option=''
          value="$token"
        else
          case "$token" in
            --*=*) option="${token%%=*}"; value="${token#*=}" ;;
            --profile|--instance|--instance-name|--model|--cwd|--accept-plan|--guardrails-source|--theme) bootstrap_option="$token"; continue ;;
            pi|codex|agy) bootstrap_host="$token"; continue ;;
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
        candidates='--profile --instance --instance-name --model --cwd --dry-run --yes --accept-plan --json --help -h pi codex agy'
      elif [[ "$bootstrap_host" == pi && "$bootstrap_profile" != clean ]]; then
        bootstrap_guardrails=1
        candidates+=' --with-guardrails --guardrails --guardrails-source'
        if [[ "$bootstrap_instance" != native ]]; then
          candidates+=' --theme'
        fi
      fi
      if [[ "$current" == = && -n "$previous" ]]; then
        current=''
      elif [[ "$current" == --*=* && -z "$previous" ]]; then
        case "${current%%=*}" in
          --profile|--instance|--instance-name|--model|--cwd|--accept-plan|--guardrails-source|--theme)
            previous="${current%%=*}"
            prefix="$previous="
            current="${current#*=}"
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
        token="${arguments[i + offset]}"
        if [[ -n "$expect" ]]; then
          if [[ "$token" == = ]]; then
            continue
          fi
          expect=''
          continue
        fi
        case "$token" in
          --accept-plan|--annotations|--approval|--backend|--base|--bin-dir|--cwd|--entry|--evidence|--focus|--guardrails-source|--head|--host|--instance|--instance-name|--model|--path|--preset|--profile|--review-model|--revision|--scope|--size|--source|--split|--surface|--target|--title|-C) expect="$token" ;;
          --*=*) ;;
          pi|codex|agy) seen_host="$token" ;;
        esac
      done
      previous="$expect"
      if [[ "$current" == = && -n "$expect" ]]; then
        current=''
      fi
      if [[ "$current" == --*=* ]] && [[ -z "$expect" ]]; then
        previous="${current%%=*}"
        prefix="$previous="
        current="${current#*=}"
      fi
      if [[ "$command" == run && -z "$seen_host" && -z "$previous" ]]; then
        candidates="$candidates pi codex agy"
      fi
    fi
    if [[ " $candidates " == *" $previous "* ]]; then
      case "$previous" in
        --host) candidates='pi codex dsh agy' ;;
        --surface) candidates='terminal-tui t3-rpc headless-print headless-json codex-app-server codex-exec agy-acp' ;;
        --evidence) candidates='-' ;;
        --backend) candidates='rex tmux zellij' ;;
        --split) candidates='right left above below' ;;
        --approval) candidates='manual smart' ;;
        --scope)
          candidates=''
          if [[ "$command" == model ]]; then
            candidates='project'
          fi
          ;;
        --target)
          if [[ "$command" == review ]]; then
            candidates='pane window direct'
          else
            candidates='project_models project_settings user_config user_mcp_config user_plugins'
          fi
          ;;
        --bin-dir|--cwd|-C|--profile|--model|--guardrails-source|--preset|--revision|--instance|--instance-name|--source|--review-model|--accept-plan|--entry|--size|--title|--base|--head|--path|--focus|--annotations) candidates='' ;;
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
          --instance) candidates='native managed' ;;
          --profile) candidates='clean daily' ;;
        --theme)
          if [[ " $candidates " == *' --theme '* ]]; then
            candidates='lytmode mocha tide system'
          fi
          ;;
      esac
    fi
  fi
  if [[ "$command" == bootstrap && "$previous" == --guardrails-source ]]; then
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
""",
    "bash": r"""_sheba_complete() {
  local -a arguments=("${COMP_WORDS[@]}")
  local offset=0
  local index=$COMP_CWORD command="${COMP_WORDS[1]-}" subcommand="${COMP_WORDS[2]-}"
  local previous="${COMP_WORDS[COMP_CWORD - 1]-}" candidates=''
  local current="${COMP_WORDS[COMP_CWORD]-}" prefix='' match
  local i=1
  while (( i < index )); do
    if [[ "${COMP_WORDS[i]-}" == "--" ]]; then
      COMPREPLY=()
      return 0
    fi
    (( i += 1 ))
  done
  if (( index == 1 )); then
    candidates='run check doctor preset init bootstrap grant export-bin claim release sync recover import model mux review completion --help -h'
  else
    case "$command" in
      run) candidates='--profile --instance --help -h' ;;
      check) candidates='--host --profile --model --preset --entry --evidence --surface --instance -C --cwd --json --help -h' ;;
      doctor) candidates='--host --profile --model --preset --entry --evidence --surface --instance -C --cwd --json --help -h' ;;
      init) candidates='--cwd --json --help -h' ;;
      bootstrap) candidates='--profile --instance --instance-name --model --cwd --dry-run --yes --accept-plan --json --help -h' ;;
      grant) candidates='--revoke --scope -C --cwd --json --help -h' ;;
      export-bin) candidates='--bin-dir --dry-run --prune --force --include-unverified --json --help -h' ;;
      claim) candidates='--host --target -C --cwd --json --accept-current --help -h' ;;
      release) candidates='--host --target -C --cwd --json --help -h' ;;
      sync) candidates='--host --target -C --cwd --json --yes --profile --prune-retired-tombstones --help -h' ;;
      recover) candidates='--host --target -C --cwd --json --help -h' ;;
      import) candidates='--host --dry-run --apply --yes --accept-plan --json --help -h' ;;
      review) candidates='--base --head --path --focus --annotations --target --backend --cwd -C --wait --json --help -h' ;;
      completion) candidates='zsh bash fish --help -h' ;;
      model)
        if (( index == 2 )); then
          candidates='list status set --help -h'
        else
          case "$subcommand" in
            list) candidates='--host --cwd --json --help -h' ;;
            status) candidates='--host --cwd --json --help -h' ;;
            set) candidates='--scope --host --cwd --json --help -h' ;;
          esac
        fi
        ;;
      mux)
        if (( index == 2 )); then
          candidates='status open run --help -h'
        else
          case "$subcommand" in
            status) candidates='--backend --cwd -C --json --help -h' ;;
            open) candidates='--backend --cwd -C --json --split --window --size --title --no-focus --help -h' ;;
            run) candidates='--backend --cwd -C --json --split --window --size --title --no-focus --wait --help -h' ;;
          esac
        fi
        ;;
      preset)
        if (( index == 2 )); then
          candidates='apply remove recover --help -h'
        else
          case "$subcommand" in
            apply) candidates='--revision --instance --source --cwd --approval --review-model --dry-run --accept-plan --json --help -h' ;;
            remove) candidates='--dry-run --accept-plan --json --help -h' ;;
            recover) candidates='--dry-run --accept-plan --json --help -h' ;;
          esac
        fi
        ;;
    esac
    if [[ "$command" == bootstrap ]]; then
      local bootstrap_host='' bootstrap_profile='' bootstrap_instance=''
      local bootstrap_option='' token option value
      local bootstrap_guardrails=0
      for (( i = 2; i < index; i++ )); do
        token="${arguments[i + offset]}"
        if [[ -n "$bootstrap_option" ]]; then
          if [[ "$token" == = ]]; then
            continue
          fi
          option="$bootstrap_option"
          bootstrap_option=''
          value="$token"
        else
          case "$token" in
            --*=*) option="${token%%=*}"; value="${token#*=}" ;;
            --profile|--instance|--instance-name|--model|--cwd|--accept-plan|--guardrails-source|--theme) bootstrap_option="$token"; continue ;;
            pi|codex|agy) bootstrap_host="$token"; continue ;;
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
        candidates='--profile --instance --instance-name --model --cwd --dry-run --yes --accept-plan --json --help -h pi codex agy'
      elif [[ "$bootstrap_host" == pi && "$bootstrap_profile" != clean ]]; then
        bootstrap_guardrails=1
        candidates+=' --with-guardrails --guardrails --guardrails-source'
        if [[ "$bootstrap_instance" != native ]]; then
          candidates+=' --theme'
        fi
      fi
      if [[ "$current" == = && -n "$previous" ]]; then
        current=''
      elif [[ "$current" == --*=* && -z "$previous" ]]; then
        case "${current%%=*}" in
          --profile|--instance|--instance-name|--model|--cwd|--accept-plan|--guardrails-source|--theme)
            previous="${current%%=*}"
            prefix="$previous="
            current="${current#*=}"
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
        token="${arguments[i + offset]}"
        if [[ -n "$expect" ]]; then
          if [[ "$token" == = ]]; then
            continue
          fi
          expect=''
          continue
        fi
        case "$token" in
          --accept-plan|--annotations|--approval|--backend|--base|--bin-dir|--cwd|--entry|--evidence|--focus|--guardrails-source|--head|--host|--instance|--instance-name|--model|--path|--preset|--profile|--review-model|--revision|--scope|--size|--source|--split|--surface|--target|--title|-C) expect="$token" ;;
          --*=*) ;;
          pi|codex|agy) seen_host="$token" ;;
        esac
      done
      previous="$expect"
      if [[ "$current" == = && -n "$expect" ]]; then
        current=''
      fi
      if [[ "$current" == --*=* ]] && [[ -z "$expect" ]]; then
        previous="${current%%=*}"
        prefix="$previous="
        current="${current#*=}"
      fi
      if [[ "$command" == run && -z "$seen_host" && -z "$previous" ]]; then
        candidates="$candidates pi codex agy"
      fi
    fi
    if [[ " $candidates " == *" $previous "* ]]; then
      case "$previous" in
        --host) candidates='pi codex dsh agy' ;;
        --surface) candidates='terminal-tui t3-rpc headless-print headless-json codex-app-server codex-exec agy-acp' ;;
        --evidence) candidates='-' ;;
        --backend) candidates='rex tmux zellij' ;;
        --split) candidates='right left above below' ;;
        --approval) candidates='manual smart' ;;
        --scope)
          candidates=''
          if [[ "$command" == model ]]; then
            candidates='project'
          fi
          ;;
        --target)
          if [[ "$command" == review ]]; then
            candidates='pane window direct'
          else
            candidates='project_models project_settings user_config user_mcp_config user_plugins'
          fi
          ;;
        --bin-dir|--cwd|-C|--profile|--model|--guardrails-source|--preset|--revision|--instance|--instance-name|--source|--review-model|--accept-plan|--entry|--size|--title|--base|--head|--path|--focus|--annotations) candidates='' ;;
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
          --instance) candidates='native managed' ;;
          --profile) candidates='clean daily' ;;
        --theme)
          if [[ " $candidates " == *' --theme '* ]]; then
            candidates='lytmode mocha tide system'
          fi
          ;;
      esac
    fi
  fi
  COMPREPLY=()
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
""",
    "fish": r"""function __sheba_context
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
            else if contains -- "$token" --profile --instance --instance-name --model --cwd --accept-plan --guardrails-source --theme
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
end
complete -c sheba -f
complete -c sheba -n '__sheba_context root' -a 'run check doctor preset init bootstrap grant export-bin claim release sync recover import model mux review completion'
complete -c sheba -n '__sheba_context model' -a 'list status set'
complete -c sheba -n '__sheba_context mux' -a 'status open run'
complete -c sheba -n '__sheba_context preset' -a 'apply remove recover'
complete -c sheba -n '__sheba_context completion' -a 'zsh bash fish'
complete -c sheba -n '__sheba_context run-host' -a 'pi codex agy'
complete -c sheba -n '__sheba_context bootstrap-host' -a 'pi codex agy'
complete -c sheba -n '__sheba_context bootstrap-theme' -l theme -r -f -a 'lytmode mocha tide system'
complete -c sheba -n '__sheba_context root' -l help
complete -c sheba -n '__sheba_context root' -s h
complete -c sheba -n '__sheba_context run' -l profile -r -f -a 'clean daily'
complete -c sheba -n '__sheba_context run' -l instance -r -f
complete -c sheba -n '__sheba_context run' -l help
complete -c sheba -n '__sheba_context run' -s h
complete -c sheba -n '__sheba_context check' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context check' -l profile -r -f -a 'clean daily'
complete -c sheba -n '__sheba_context check' -l model -r -f
complete -c sheba -n '__sheba_context check' -l preset -r -f
complete -c sheba -n '__sheba_context check' -l entry -r -f
complete -c sheba -n '__sheba_context check' -l evidence -r -f -a '-'
complete -c sheba -n '__sheba_context check' -l surface -r -f -a 'terminal-tui t3-rpc headless-print headless-json codex-app-server codex-exec agy-acp'
complete -c sheba -n '__sheba_context check' -l instance -r -f
complete -c sheba -n '__sheba_context check' -s C -r -f
complete -c sheba -n '__sheba_context check' -l cwd -r -f
complete -c sheba -n '__sheba_context check' -l json
complete -c sheba -n '__sheba_context check' -l help
complete -c sheba -n '__sheba_context check' -s h
complete -c sheba -n '__sheba_context doctor' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context doctor' -l profile -r -f -a 'clean daily'
complete -c sheba -n '__sheba_context doctor' -l model -r -f
complete -c sheba -n '__sheba_context doctor' -l preset -r -f
complete -c sheba -n '__sheba_context doctor' -l entry -r -f
complete -c sheba -n '__sheba_context doctor' -l evidence -r -f -a '-'
complete -c sheba -n '__sheba_context doctor' -l surface -r -f -a 'terminal-tui t3-rpc headless-print headless-json codex-app-server codex-exec agy-acp'
complete -c sheba -n '__sheba_context doctor' -l instance -r -f
complete -c sheba -n '__sheba_context doctor' -s C -r -f
complete -c sheba -n '__sheba_context doctor' -l cwd -r -f
complete -c sheba -n '__sheba_context doctor' -l json
complete -c sheba -n '__sheba_context doctor' -l help
complete -c sheba -n '__sheba_context doctor' -s h
complete -c sheba -n '__sheba_context preset' -l help
complete -c sheba -n '__sheba_context preset' -s h
complete -c sheba -n '__sheba_context init' -l cwd -r -f
complete -c sheba -n '__sheba_context init' -l json
complete -c sheba -n '__sheba_context init' -l help
complete -c sheba -n '__sheba_context init' -s h
complete -c sheba -n '__sheba_context bootstrap' -l profile -r -f -a 'clean daily'
complete -c sheba -n '__sheba_context bootstrap' -l instance -r -f -a 'native managed'
complete -c sheba -n '__sheba_context bootstrap' -l instance-name -r -f
complete -c sheba -n '__sheba_context bootstrap' -l model -r -f
complete -c sheba -n '__sheba_context bootstrap' -l cwd -r -f
complete -c sheba -n '__sheba_context bootstrap' -l dry-run
complete -c sheba -n '__sheba_context bootstrap' -l yes
complete -c sheba -n '__sheba_context bootstrap' -l accept-plan -r -f
complete -c sheba -n '__sheba_context bootstrap' -l json
complete -c sheba -n '__sheba_context bootstrap' -l help
complete -c sheba -n '__sheba_context bootstrap' -s h
complete -c sheba -n '__sheba_context grant' -l revoke
complete -c sheba -n '__sheba_context grant' -l scope -r -f
complete -c sheba -n '__sheba_context grant' -s C -r -f
complete -c sheba -n '__sheba_context grant' -l cwd -r -f
complete -c sheba -n '__sheba_context grant' -l json
complete -c sheba -n '__sheba_context grant' -l help
complete -c sheba -n '__sheba_context grant' -s h
complete -c sheba -n '__sheba_context export-bin' -l bin-dir -r -f
complete -c sheba -n '__sheba_context export-bin' -l dry-run
complete -c sheba -n '__sheba_context export-bin' -l prune
complete -c sheba -n '__sheba_context export-bin' -l force
complete -c sheba -n '__sheba_context export-bin' -l include-unverified
complete -c sheba -n '__sheba_context export-bin' -l json
complete -c sheba -n '__sheba_context export-bin' -l help
complete -c sheba -n '__sheba_context export-bin' -s h
complete -c sheba -n '__sheba_context claim' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context claim' -l target -r -f -a 'project_models project_settings user_config user_mcp_config user_plugins'
complete -c sheba -n '__sheba_context claim' -s C -r -f
complete -c sheba -n '__sheba_context claim' -l cwd -r -f
complete -c sheba -n '__sheba_context claim' -l json
complete -c sheba -n '__sheba_context claim' -l accept-current
complete -c sheba -n '__sheba_context claim' -l help
complete -c sheba -n '__sheba_context claim' -s h
complete -c sheba -n '__sheba_context release' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context release' -l target -r -f -a 'project_models project_settings user_config user_mcp_config user_plugins'
complete -c sheba -n '__sheba_context release' -s C -r -f
complete -c sheba -n '__sheba_context release' -l cwd -r -f
complete -c sheba -n '__sheba_context release' -l json
complete -c sheba -n '__sheba_context release' -l help
complete -c sheba -n '__sheba_context release' -s h
complete -c sheba -n '__sheba_context sync' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context sync' -l target -r -f -a 'project_models project_settings user_config user_mcp_config user_plugins'
complete -c sheba -n '__sheba_context sync' -s C -r -f
complete -c sheba -n '__sheba_context sync' -l cwd -r -f
complete -c sheba -n '__sheba_context sync' -l json
complete -c sheba -n '__sheba_context sync' -l yes
complete -c sheba -n '__sheba_context sync' -l profile -r -f
complete -c sheba -n '__sheba_context sync' -l prune-retired-tombstones
complete -c sheba -n '__sheba_context sync' -l help
complete -c sheba -n '__sheba_context sync' -s h
complete -c sheba -n '__sheba_context recover' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context recover' -l target -r -f -a 'project_models project_settings user_config user_mcp_config user_plugins'
complete -c sheba -n '__sheba_context recover' -s C -r -f
complete -c sheba -n '__sheba_context recover' -l cwd -r -f
complete -c sheba -n '__sheba_context recover' -l json
complete -c sheba -n '__sheba_context recover' -l help
complete -c sheba -n '__sheba_context recover' -s h
complete -c sheba -n '__sheba_context import' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context import' -l dry-run
complete -c sheba -n '__sheba_context import' -l apply
complete -c sheba -n '__sheba_context import' -l yes
complete -c sheba -n '__sheba_context import' -l accept-plan -r -f
complete -c sheba -n '__sheba_context import' -l json
complete -c sheba -n '__sheba_context import' -l help
complete -c sheba -n '__sheba_context import' -s h
complete -c sheba -n '__sheba_context model' -l help
complete -c sheba -n '__sheba_context model' -s h
complete -c sheba -n '__sheba_context mux' -l help
complete -c sheba -n '__sheba_context mux' -s h
complete -c sheba -n '__sheba_context review' -l base -r -f
complete -c sheba -n '__sheba_context review' -l head -r -f
complete -c sheba -n '__sheba_context review' -l path -r -f
complete -c sheba -n '__sheba_context review' -l focus -r -f
complete -c sheba -n '__sheba_context review' -l annotations -r -f
complete -c sheba -n '__sheba_context review' -l target -r -f -a 'pane window direct'
complete -c sheba -n '__sheba_context review' -l backend -r -f -a 'rex tmux zellij'
complete -c sheba -n '__sheba_context review' -l cwd -r -f
complete -c sheba -n '__sheba_context review' -s C -r -f
complete -c sheba -n '__sheba_context review' -l wait
complete -c sheba -n '__sheba_context review' -l json
complete -c sheba -n '__sheba_context review' -l help
complete -c sheba -n '__sheba_context review' -s h
complete -c sheba -n '__sheba_context completion' -l help
complete -c sheba -n '__sheba_context completion' -s h
complete -c sheba -n '__sheba_context model list' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context model list' -l cwd -r -f
complete -c sheba -n '__sheba_context model list' -l json
complete -c sheba -n '__sheba_context model list' -l help
complete -c sheba -n '__sheba_context model list' -s h
complete -c sheba -n '__sheba_context model status' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context model status' -l cwd -r -f
complete -c sheba -n '__sheba_context model status' -l json
complete -c sheba -n '__sheba_context model status' -l help
complete -c sheba -n '__sheba_context model status' -s h
complete -c sheba -n '__sheba_context model set' -l scope -r -f -a 'project'
complete -c sheba -n '__sheba_context model set' -l host -r -f -a 'pi codex dsh agy'
complete -c sheba -n '__sheba_context model set' -l cwd -r -f
complete -c sheba -n '__sheba_context model set' -l json
complete -c sheba -n '__sheba_context model set' -l help
complete -c sheba -n '__sheba_context model set' -s h
complete -c sheba -n '__sheba_context mux status' -l backend -r -f -a 'rex tmux zellij'
complete -c sheba -n '__sheba_context mux status' -l cwd -r -f
complete -c sheba -n '__sheba_context mux status' -s C -r -f
complete -c sheba -n '__sheba_context mux status' -l json
complete -c sheba -n '__sheba_context mux status' -l help
complete -c sheba -n '__sheba_context mux status' -s h
complete -c sheba -n '__sheba_context mux open' -l backend -r -f -a 'rex tmux zellij'
complete -c sheba -n '__sheba_context mux open' -l cwd -r -f
complete -c sheba -n '__sheba_context mux open' -s C -r -f
complete -c sheba -n '__sheba_context mux open' -l json
complete -c sheba -n '__sheba_context mux open' -l split -r -f -a 'right left above below'
complete -c sheba -n '__sheba_context mux open' -l window
complete -c sheba -n '__sheba_context mux open' -l size -r -f
complete -c sheba -n '__sheba_context mux open' -l title -r -f
complete -c sheba -n '__sheba_context mux open' -l no-focus
complete -c sheba -n '__sheba_context mux open' -l help
complete -c sheba -n '__sheba_context mux open' -s h
complete -c sheba -n '__sheba_context mux run' -l backend -r -f -a 'rex tmux zellij'
complete -c sheba -n '__sheba_context mux run' -l cwd -r -f
complete -c sheba -n '__sheba_context mux run' -s C -r -f
complete -c sheba -n '__sheba_context mux run' -l json
complete -c sheba -n '__sheba_context mux run' -l split -r -f -a 'right left above below'
complete -c sheba -n '__sheba_context mux run' -l window
complete -c sheba -n '__sheba_context mux run' -l size -r -f
complete -c sheba -n '__sheba_context mux run' -l title -r -f
complete -c sheba -n '__sheba_context mux run' -l no-focus
complete -c sheba -n '__sheba_context mux run' -l wait
complete -c sheba -n '__sheba_context mux run' -l help
complete -c sheba -n '__sheba_context mux run' -s h
complete -c sheba -n '__sheba_context preset apply' -l revision -r -f
complete -c sheba -n '__sheba_context preset apply' -l instance -r -f
complete -c sheba -n '__sheba_context preset apply' -l source -r -f
complete -c sheba -n '__sheba_context preset apply' -l cwd -r -f
complete -c sheba -n '__sheba_context preset apply' -l approval -r -f -a 'manual smart'
complete -c sheba -n '__sheba_context preset apply' -l review-model -r -f
complete -c sheba -n '__sheba_context preset apply' -l dry-run
complete -c sheba -n '__sheba_context preset apply' -l accept-plan -r -f
complete -c sheba -n '__sheba_context preset apply' -l json
complete -c sheba -n '__sheba_context preset apply' -l help
complete -c sheba -n '__sheba_context preset apply' -s h
complete -c sheba -n '__sheba_context preset remove' -l dry-run
complete -c sheba -n '__sheba_context preset remove' -l accept-plan -r -f
complete -c sheba -n '__sheba_context preset remove' -l json
complete -c sheba -n '__sheba_context preset remove' -l help
complete -c sheba -n '__sheba_context preset remove' -s h
complete -c sheba -n '__sheba_context preset recover' -l dry-run
complete -c sheba -n '__sheba_context preset recover' -l accept-plan -r -f
complete -c sheba -n '__sheba_context preset recover' -l json
complete -c sheba -n '__sheba_context preset recover' -l help
complete -c sheba -n '__sheba_context preset recover' -s h
complete -c sheba -n '__sheba_context bootstrap-guardrails' -l with-guardrails
complete -c sheba -n '__sheba_context bootstrap-guardrails' -l guardrails
complete -c sheba -n '__sheba_context bootstrap-guardrails' -l guardrails-source -r -f -a '(__fish_complete_directories)'
""",
}
# END GENERATED COMPLETIONS

SHELLS = tuple(_SCRIPTS)


def completion_script(shell: str) -> str:
    """Return a static completion script for an already validated shell."""
    return _SCRIPTS.get(shell, _SCRIPTS["zsh"])


def emit_completion(shell: str) -> int:
    """Write a completion script without loading command or host configuration."""
    import sys

    text = completion_script(shell)
    stream = sys.stdout
    try:
        buf = getattr(stream, "buffer", None)
        encoding = getattr(stream, "encoding", None)
        if buf is not None and encoding in (None, "utf-8", "UTF-8", "ascii", "ASCII"):
            stream.flush()
            view = memoryview(text.encode("utf-8"))
            while view:
                written = buf.write(view)
                if written is None or written <= 0:
                    raise OSError("output stream write made no progress")
                view = view[written:]
            buf.flush()
        else:
            from sheba._stdio import write_text

            write_text(stream, text)
    except (OSError, ValueError):
        from contextlib import suppress

        from sheba._stdio import discard_broken_stream, write_text

        discard_broken_stream(stream)
        with suppress(OSError, ValueError):
            write_text(sys.stderr, "sheba: failed to write output stream\n")
        return 6  # I/O error
    return 0


def try_completion(argv: list[str]) -> int | None:
    """Handle the two-argument form, leaving other syntax to the CLI parser."""
    if len(argv) == 2 and argv[0] == "completion" and argv[1] in SHELLS:
        return emit_completion(argv[1])
    return None
