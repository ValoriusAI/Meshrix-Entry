// Release builds ship as a Windows GUI binary: the console subsystem would
// otherwise flash a terminal window on launch. Debug builds keep the console
// so tracing output stays visible.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

//! Meshrix Entry — native GPU-accelerated managed-endpoint desktop shell (GPUI).

mod app;
mod assets;
mod text_input;
mod theme;
mod views;
mod worker;

use clap::Parser;
use gpui::{px, size, App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowOptions};
use meshrix_entry_core::bootstrap::Bootstrap;

use crate::app::EntryWorkspace;
use crate::assets::EmbeddedAssets;
use crate::text_input::bind_text_input_keys;
use crate::worker::spawn_worker;

const DEFAULT_WINDOW_WIDTH: f32 = 900.0;
const DEFAULT_WINDOW_HEIGHT: f32 = 580.0;
const MIN_WINDOW_WIDTH: f32 = 760.0;
const MIN_WINDOW_HEIGHT: f32 = 500.0;

#[derive(Parser)]
#[command(
    name = "meshrix-entry-gui",
    version,
    about = "Meshrix Entry GPUI desktop shell"
)]
struct GuiOptions {
    #[command(subcommand)]
    defense: Option<meshrix_entry_core::managed::defense::DefenseCommand>,
    #[command(flatten)]
    bootstrap: Bootstrap,
}

fn launch_args(
    args: impl Iterator<Item = std::ffi::OsString>,
) -> impl Iterator<Item = std::ffi::OsString> {
    // LaunchServices can append a process serial number when opening an app bundle.
    args.filter(|arg| !arg.as_encoded_bytes().starts_with(b"-psn_"))
}

fn main() -> anyhow::Result<()> {
    let opts = GuiOptions::parse_from(launch_args(std::env::args_os()));

    if let Some(command) = opts.defense {
        std::process::exit(command.run(Some(&opts.bootstrap.data_dir()?)))
    }
    if let Err(err) = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init()
    {
        eprintln!("warning: failed to initialize tracing subscriber: {err}");
    }

    let data_dir = opts.bootstrap.data_dir()?;
    let wrap_secret = opts.bootstrap.wrap_secret()?;
    let bridge = spawn_worker(data_dir.clone(), wrap_secret)?;

    gpui_platform::application()
        .with_assets(EmbeddedAssets)
        .run(move |cx: &mut App| {
            if let Err(err) = cx.text_system().add_fonts(crate::assets::embedded_fonts()) {
                tracing::warn!(%err, "failed to load embedded fonts");
            }
            bind_text_input_keys(cx);
            cx.activate(true);

            let bounds = Bounds::centered(
                None,
                size(px(DEFAULT_WINDOW_WIDTH), px(DEFAULT_WINDOW_HEIGHT)),
                cx,
            );
            let window_options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Meshrix Entry".into()),
                    appears_transparent: false,
                    traffic_light_position: None,
                }),
                focus: true,
                show: true,
                app_id: Some("ai.meshrix.entry".to_string()),
                ..Default::default()
            };

            if let Err(err) = cx.open_window(window_options, |_window, cx| {
                cx.new(|cx| EntryWorkspace::new(data_dir, bridge, cx))
            }) {
                tracing::error!(%err, "failed to open Meshrix Entry GPUI window");
                cx.quit();
            }
        });

    Ok(())
}

#[cfg(test)]
mod gui_cli_tests {
    use super::*;
    use gpui::AssetSource;
    use meshrix_entry_core::terminal::{TerminalColor, TerminalSanitizer};

    #[test]
    fn cli_version_and_help_exit_before_window() {
        use clap::error::ErrorKind;
        for (flag, kind) in [
            ("--version", ErrorKind::DisplayVersion),
            ("-V", ErrorKind::DisplayVersion),
            ("--help", ErrorKind::DisplayHelp),
            ("-h", ErrorKind::DisplayHelp),
        ] {
            assert_eq!(
                GuiOptions::try_parse_from(["gui", flag])
                    .err()
                    .unwrap()
                    .kind(),
                kind
            );
        }
    }

    #[test]
    fn cli_ignores_macos_psn_and_parses_explicit_options() {
        let args = [
            "gui",
            "-psn_0_424242",
            "--data-dir",
            "profile",
            "--custody",
            "file",
        ];
        let parsed =
            GuiOptions::try_parse_from(launch_args(args.into_iter().map(Into::into))).unwrap();
        assert_eq!(
            parsed.bootstrap.data_dir().unwrap(),
            std::path::Path::new("profile")
        );
        assert!(parsed.bootstrap.wrap_secret().is_err());
        assert!(GuiOptions::try_parse_from(["gui", "--bogus"]).is_err());
        assert!(GuiOptions::try_parse_from(["gui", "--custody", "unknown"]).is_err());
    }

    #[test]
    fn embedded_svg_assets_all_resolve() {
        let assets = EmbeddedAssets;
        let listed = assets.list("icons").unwrap();
        assert!(listed.len() >= 16);
        for item in listed {
            let bytes = assets
                .load(&item)
                .unwrap()
                .unwrap_or_else(|| panic!("missing icon asset {item}"));
            let text = std::str::from_utf8(&bytes).expect("svg must be valid utf-8");
            assert!(text.contains("<svg"), "asset {item} must contain <svg");
        }
        let logo = assets
            .load(crate::assets::icons::BRAND_LOGO)
            .unwrap()
            .expect("brand logo png embedded");
        assert!(logo.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(crate::assets::embedded_fonts().len(), 6);
    }

    #[test]
    fn terminal_color_mapping_and_sanitizer_render_cleanly() {
        let mut san = TerminalSanitizer::new(128);
        san.push_bytes(
            b"\x1b]52;c;c2VjcmV0\x07\x1b[32mPASS\x1b[0m \x1b[38;2;255;80;40mWARN\x1b[0m\n",
        );
        let lines = san.rendered_lines();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].plain_text(), "PASS WARN");
        let c0 = crate::theme::terminal_color_to_hsla(lines[0].spans[0].style.fg);
        let c2 = crate::theme::terminal_color_to_hsla(TerminalColor::Rgb(255, 80, 40));
        assert!(c0.is_some());
        assert!(c2.is_some());
        assert!(crate::theme::terminal_color_to_hsla(TerminalColor::Default).is_none());
    }

    #[test]
    fn default_and_minimum_window_dimensions_stay_compact() {
        const {
            assert!(MIN_WINDOW_WIDTH < DEFAULT_WINDOW_WIDTH);
            assert!(MIN_WINDOW_HEIGHT < DEFAULT_WINDOW_HEIGHT);
        }
        assert_eq!(
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT),
            (900.0, 580.0)
        );
        assert_eq!((MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT), (760.0, 500.0));
    }
}
