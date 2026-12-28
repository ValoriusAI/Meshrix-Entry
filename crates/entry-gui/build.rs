//! Rasterizes the canonical organization logo (`assets/brand/logo.svg`) into
//! the sleek obsidian rounded-squircle desktop tile (`OUT_DIR/logo.png`) plus
//! standard multi-resolution icon variants in `OUT_DIR`.
//!
//! All raster outputs derive deterministically from the canonical SVG at build
//! time via `resvg` + `tiny-skia`, keeping runtime zero-external-asset.

use std::path::{Path, PathBuf};

use resvg::tiny_skia;

const LOGO_SIZE: u32 = 256;
/// Apple macOS icon grid safe area (~80.47% = 824 / 1024).
const TILE_FILL: f32 = 0.804_687_5;
/// Apple squircle corner radius fraction (185.4 / 824 = 0.225).
const CORNER: f32 = 0.225;
/// Obsidian tile fill matching the Meshrix-Platform organization mark.
const TILE_BG: (u8, u8, u8) = (0x08, 0x09, 0x0c);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let crate_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").ok_or("CARGO_MANIFEST_DIR is not set")?,
    );
    let svg_path = crate_dir.join("../../assets/brand/logo.svg");
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?);
    let out_png = out_dir.join("logo.png");
    println!("cargo:rerun-if-changed={}", svg_path.display());

    if svg_path.is_file() {
        let raw_svg = std::fs::read_to_string(&svg_path)?;
        // Embedded GPUI chrome mark (rendered optically bold so 20px-64px UI tiles stay crisp).
        compose_tile(
            &tune_svg(&raw_svg, StrokeProfile::SmallUi),
            LOGO_SIZE,
            &out_png,
        )?;

        // Multi-resolution app icon set in OUT_DIR for packaging/redeploy scripts.
        for &(sz, profile) in &[
            (1024_u32, StrokeProfile::DesktopLarge),
            (512, StrokeProfile::DesktopLarge),
            (256, StrokeProfile::DesktopMedium),
            (128, StrokeProfile::DesktopMedium),
            (64, StrokeProfile::SmallUi),
            (32, StrokeProfile::SmallUi),
            (16, StrokeProfile::Tiny),
        ] {
            let tuned = tune_svg(&raw_svg, profile);
            compose_tile(&tuned, sz, &out_dir.join(format!("app_icon_{sz}.png")))?;
        }
        // Full-bleed square mark (256x256) for web/email square-badge surfaces.
        compose_square(
            &tune_svg(&raw_svg, StrokeProfile::SmallUi),
            256,
            &out_dir.join("mark_square_256.png"),
        )?;
    } else {
        let baked = crate_dir.join("assets/logo.png");
        if !baked.is_file() {
            return Err("neither assets/brand/logo.svg nor assets/logo.png found".into());
        }
        std::fs::copy(&baked, &out_png)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum StrokeProfile {
    DesktopLarge,
    DesktopMedium,
    SmallUi,
    Tiny,
}

/// Adjusts stroke weights and central arch mask clearance for optical legibility
/// at each target icon scale while preserving exact canonical node coordinates.
fn tune_svg(svg: &str, profile: StrokeProfile) -> Vec<u8> {
    let (outer_w, diag_w, arch_w, mask_r) = match profile {
        StrokeProfile::DesktopLarge => ("4.8", "4.4", "6.2", 33.4_f32),
        StrokeProfile::DesktopMedium => ("6.0", "5.5", "7.6", 34.2_f32),
        StrokeProfile::SmallUi => ("7.8", "7.2", "9.8", 35.4_f32),
        StrokeProfile::Tiny => ("12.0", "10.5", "14.5", 38.0_f32),
    };
    let left_x = 310.0 - mask_r;
    let right_x = 310.0 + mask_r;
    let mask_path =
        format!("M{left_x:.1} 274V165A{mask_r:.1} {mask_r:.1} 0 0 1 {right_x:.1} 165V274Z");
    svg.replace("M277.4 272V165A32.6 32.6 0 0 1 342.6 165V272Z", &mask_path)
        .replace(
            "stroke-width=\"3.4\"",
            &format!("stroke-width=\"{diag_w}\""),
        )
        .replace(
            "stroke-width=\"4.8\"",
            &format!("stroke-width=\"{arch_w}\""),
        )
        .replace(
            "stroke-width=\"3.6\"",
            &format!("stroke-width=\"{outer_w}\""),
        )
        .into_bytes()
}

fn compose_tile(
    svg: &[u8],
    canvas_size: u32,
    out: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let tree = resvg::usvg::Tree::from_data(svg, &resvg::usvg::Options::default())?;
    let svg_size = tree.size();

    let tile = canvas_size as f32 * TILE_FILL;
    let pad = (canvas_size as f32 - tile) / 2.0;

    // Render white-on-black SVG strokes scaled cleanly inside the rounded tile bounds.
    let mut strokes = tiny_skia::Pixmap::new(canvas_size, canvas_size)
        .ok_or("failed to allocate stroke pixmap")?;
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(tile / svg_size.width(), tile / svg_size.height())
            .post_translate(pad, pad),
        &mut strokes.as_mut(),
    );

    let mut dst =
        tiny_skia::Pixmap::new(canvas_size, canvas_size).ok_or("failed to allocate tile pixmap")?;
    let path = rounded_rect(pad, pad, tile, tile, tile * CORNER)?;
    let mut bg_paint = tiny_skia::Paint::default();
    bg_paint.set_color_rgba8(TILE_BG.0, TILE_BG.1, TILE_BG.2, 255);
    bg_paint.anti_alias = true;
    dst.fill_path(
        &path,
        &bg_paint,
        tiny_skia::FillRule::Winding,
        tiny_skia::Transform::default(),
        None,
    );

    // Composite white mark strokes onto the obsidian tile, preserving tile alpha.
    let s = strokes.pixels();
    for (px, stroke_px) in dst.pixels_mut().iter_mut().zip(s.iter()) {
        let cov = u32::from(px.alpha());
        if cov == 0 {
            *px = tiny_skia::PremultipliedColorU8::TRANSPARENT;
            continue;
        }
        let stroke = u32::from(stroke_px.red());
        let ch = |c: u32| (c * (255 - stroke) + 255 * stroke) / 255 * cov / 255;
        let r = u8::try_from(ch(u32::from(TILE_BG.0)))?;
        let g = u8::try_from(ch(u32::from(TILE_BG.1)))?;
        let b = u8::try_from(ch(u32::from(TILE_BG.2)))?;
        let a = u8::try_from(cov)?;
        *px = tiny_skia::PremultipliedColorU8::from_rgba(r, g, b, a)
            .ok_or("invalid premultiplied pixel")?;
    }

    // Crisp subtle inner rim so the dark squircle stands out on dark OS Docks and headers.
    let border_w = (canvas_size as f32 * 0.008).max(1.0);
    let inset = border_w * 0.5;
    let rim_path = rounded_rect(
        pad + inset,
        pad + inset,
        tile - border_w,
        tile - border_w,
        (tile - border_w) * CORNER,
    )?;
    let mut rim_paint = tiny_skia::Paint::default();
    rim_paint.set_color_rgba8(255, 255, 255, 42);
    rim_paint.anti_alias = true;
    let stroke_style = tiny_skia::Stroke {
        width: border_w,
        ..tiny_skia::Stroke::default()
    };
    dst.stroke_path(
        &rim_path,
        &rim_paint,
        &stroke_style,
        tiny_skia::Transform::default(),
        None,
    );

    dst.save_png(out)?;
    Ok(())
}

fn compose_square(
    svg: &[u8],
    canvas_size: u32,
    out: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let tree = resvg::usvg::Tree::from_data(svg, &resvg::usvg::Options::default())?;
    let svg_size = tree.size();
    let mut dst = tiny_skia::Pixmap::new(canvas_size, canvas_size)
        .ok_or("failed to allocate square pixmap")?;
    dst.fill(tiny_skia::Color::BLACK);
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(
            canvas_size as f32 / svg_size.width(),
            canvas_size as f32 / svg_size.height(),
        ),
        &mut dst.as_mut(),
    );
    dst.save_png(out)?;
    Ok(())
}

fn rounded_rect(
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    rad: f32,
) -> Result<tiny_skia::Path, Box<dyn std::error::Error>> {
    const K: f32 = 0.552_284_8;
    let k = rad * K;
    let (r, b) = (x + w, y + h);
    let mut p = tiny_skia::PathBuilder::new();
    p.move_to(x + rad, y);
    p.line_to(r - rad, y);
    p.cubic_to(r - rad + k, y, r, y + rad - k, r, y + rad);
    p.line_to(r, b - rad);
    p.cubic_to(r, b - rad + k, r - rad + k, b, r - rad, b);
    p.line_to(x + rad, b);
    p.cubic_to(x + rad - k, b, x, b - rad + k, x, b - rad);
    p.line_to(x, y + rad);
    p.cubic_to(x, y + rad - k, x + rad - k, y, x + rad, y);
    p.close();
    Ok(p.finish().ok_or("failed to build rounded rect path")?)
}
