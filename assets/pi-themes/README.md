# Dark themes for Pi

Start with **Sheba Lytmode** if you want a clear input border and easy-to-read shortcuts. These themes work best in a truecolor terminal with a dark background. Pi uses your terminal's background for the main canvas.

| Bootstrap choice | Pi theme | What to look for | Source |
| --- | --- | --- | --- |
| `lytmode` | [Sheba Lytmode](sheba-lytmode.json) | Cyan focus, pink keywords and orange warnings. Brighter secondary text keeps the approval keys visible. | Adapted from [lytmode.nvim](https://github.com/github-main-user/lytmode.nvim/tree/9ceaa04525edcc9dadfa7ff5cb835e7f49cfc71d) for Neovim. [MIT notice](sheba-lytmode.LICENSE.txt) |
| `mocha` | [Catppuccin Mocha](catppuccin-mocha.json) | Lavender syntax with peach headings. Look at the dimmer key hints on your own background. | Unmodified [catppuccin-pi-theme 0.1.6](https://www.npmjs.com/package/catppuccin-pi-theme/v/0.1.6). [MIT notice](catppuccin-mocha.LICENSE.txt) |
| `tide` | [Sheba Tide](sheba-tide.json) | Mint headings and a softer blue input border for a quieter screen. | Original Sheba palette. [Project license](../../LICENSE) |

The wheel and source distribution include all three themes and their licenses.

## Choose during setup

Interactive bootstrap offers the theme choices when it creates a managed instance with the standard Pi Daily profile. Press **Enter** to select `system`, or pass a short name to `sheba bootstrap pi --profile daily --instance managed --theme lytmode`. Preview first by adding `--dry-run --json`.

Bootstrap copies only the selected JSON and its accompanying `LICENSE.txt` notice if provided into the instance’s `themes/` directory. It saves a Pi theme preference such as `system/sheba-lytmode`. Pi detects the terminal appearance and uses Pi System in light mode and the selected theme in dark mode. `system` and an omitted choice in non-interactive setup keep Pi’s default without writing a theme preference.

Bootstrap skips theme setup for existing managed instances and custom Daily profiles. Native mode, other hosts and `clean` reject the bootstrap option. Any launcher sharing the instance, including `clean`, uses the same saved preference.

## Try one session

From a Sheba source checkout with Pi Daily already configured, run

```sh
theme=sheba-lytmode
sheba run pi --profile daily -- --theme "$PWD/assets/pi-themes/$theme.json" --use-theme "$theme"
```

Change `theme` to `catppuccin-mocha` or `sheba-tide` to try another palette. To launch from your own project, replace `$PWD` in the theme path with the absolute path to the Sheba checkout.

After `sheba run … --`, Pi 1.10.0 takes a JSON path in `--theme PATH` and its full theme name in `--use-theme NAME`. These flags apply for one invocation. Launch without them to return to your saved preference.

## Select a theme in an existing managed instance

Copy the chosen JSON and its accompanying notice, if provided, into `themes/` in the **managed instance’s Pi agent directory**, keeping their filenames. Restart Pi and open `/settings` → **Theme**. The saved choice applies to other launchers that share that instance.
